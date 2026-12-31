/* Pi-hole: A black hole for Internet advertisements
*  (c) 2017 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Regular Expressions
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "regex_r.h"
#include "timers.h"
#include "log.h"
#include "config/config.h"
// data getter functions
#include "datastructure.h"
#include "database/gravity-db.h"
#include "database/message-table.h"
// init_shmem()
#include "shmem.h"
// readFTLconf()
#include "config/config.h"
// cli_stuff()
#include "args.h"
// set_event()
#include "events.h"
// killed
#include "signals.h"

const char *regextype[REGEX_MAX] = { "deny", "allow", "CLI" };
// Safety-measure for future extensions
#if TYPE_MAX > 30
#error "Too many query types to be handled by a 32-bit integer"
#endif

static regexData *allow_regex = NULL;
static regexData  *deny_regex = NULL;
static regexData    cli_regex = { 0 };
static unsigned int num_regex[REGEX_MAX] = { 0 };
unsigned int regex_change = 0;
static char regex_msg[REGEX_MSG_LEN] = { 0 };

static inline regexData *get_regex_ptr(const enum regex_type regexid)
{
	switch (regexid)
	{
		case REGEX_DENY:
			return deny_regex;
		case REGEX_ALLOW:
			return allow_regex;
		case REGEX_CLI:
			return &cli_regex;
		case REGEX_MAX: // Fall through
		default: // This is not possible
			return NULL;
	}
}

static inline void free_regex_ptr(const enum regex_type regexid)
{
	regexData **regex = NULL;
	switch (regexid)
	{
		case REGEX_DENY:
			regex = &deny_regex;
			break;
		case REGEX_ALLOW:
			regex = &allow_regex;
			break;
		case REGEX_CLI:
			// cannot be freed
			return;
		case REGEX_MAX: // Fall through
		default: // This is not possible
			return;
	}

	// Free pointer (if not already NULL)
	if(*regex != NULL)
	{
		free(*regex);
		*regex = NULL;
	}
}

static __attribute__ ((pure)) regexData *get_regex_ptr_from_id(unsigned int regexID)
{
	unsigned int maxi;
	enum regex_type regex_type;
	if(regexID < num_regex[REGEX_DENY])
	{
		// Regex blacklist
		regex_type = REGEX_DENY;
		maxi = num_regex[REGEX_DENY];
	}
	else
	{
		// Subtract regex blacklist
		regexID -= num_regex[REGEX_DENY];

		// Check for regex whitelist
		if(regexID < num_regex[REGEX_ALLOW])
		{
			// Regex whitelist
			regex_type = REGEX_ALLOW;
			maxi = num_regex[REGEX_ALLOW];
		}
		else
		{
			// Subtract regex whitelist
			regexID -= num_regex[REGEX_ALLOW];

			// CLI regex
			regex_type = REGEX_CLI;
			maxi = num_regex[REGEX_CLI];
		}
	}

	regexData *regex = get_regex_ptr(regex_type);
	if(regex != NULL && regexID < maxi)
		return &(regex[regexID]);

	return NULL;
}

unsigned int __attribute__((pure)) get_num_regex(const enum regex_type regexid)
{
	// count number of all available reges
	if(regexid == REGEX_MAX)
	{
		unsigned int num = 0;
		for(unsigned int i = 0; i < REGEX_MAX; i++)
			num += num_regex[i];
		return num;
	}

	// else: specific regex type
	return num_regex[regexid];
}

#define FTL_REGEX_SEP ";"
/* Compile regular expressions into data structures that can be used with
   regexec() to match against a string */
// Detect a repetition quantifier at p and whether it is unbounded (*, +,
// {n,}, {,}). Sets *adv to the number of characters the quantifier occupies
// (0 if there is none).
static bool regex_quant_unbounded(const char *p, size_t *adv)
{
	if(*p == '*' || *p == '+')
	{
		*adv = 1;
		return true;
	}
	if(*p == '?')
	{
		*adv = 1;
		return false;
	}
	if(*p == '{')
	{
		const char *q = p + 1;
		bool comma = false, upper = false;
		for(; *q != '\0' && *q != '}'; q++)
		{
			if(*q == ',')
				comma = true;
			else if(comma && *q >= '0' && *q <= '9')
				upper = true;
		}
		if(*q != '}')
		{
			// Malformed; let regcomp report it.
			*adv = 0;
			return false;
		}
		*adv = (size_t)(q - p) + 1;
		// A comma without an upper bound makes the repetition unbounded.
		return comma && !upper;
	}
	*adv = 0;
	return false;
}

// TRE's backtracking matcher, used whenever a pattern carries a back-reference,
// can loop without consuming input when a back-reference sits inside an
// unbounded repetition. In FTL that matcher runs in the DNS path under the SHM
// lock, so reject such a pattern at compile time rather than risk a stall.
static bool regex_backref_in_unbounded_repeat(const char *re)
{
	size_t ngroups = 0;
	for(const char *c = re; *c != '\0'; c++)
		if(*c == '(')
			ngroups++;

	bool *has_backref = ngroups > 0 ? calloc(ngroups, sizeof(bool)) : NULL;
	if(ngroups > 0 && has_backref == NULL)
		return false;

	bool found = false;
	size_t depth = 0;
	const char *p = re;
	while(*p != '\0' && !found)
	{
		if(*p == '\\')
		{
			if(p[1] == '\0')
			{
				p++;
				continue;
			}
			if(p[1] >= '1' && p[1] <= '9')
			{
				if(depth > 0 && depth <= ngroups)
					has_backref[depth - 1] = true;
				size_t adv = 0;
				if(regex_quant_unbounded(p + 2, &adv))
					found = true;
				p += 2 + adv;
				continue;
			}
			p += 2;
			continue;
		}
		if(*p == '[')
		{
			// Skip a bracket expression; its contents are all literal.
			p++;
			if(*p == '^')
				p++;
			if(*p == ']')
				p++;
			while(*p != '\0' && *p != ']')
				p++;
			if(*p == ']')
				p++;
			continue;
		}
		if(*p == '(')
		{
			if(depth < ngroups)
				has_backref[depth] = false;
			depth++;
			p++;
			continue;
		}
		if(*p == ')' && depth > 0)
		{
			depth--;
			bool grp = depth < ngroups ? has_backref[depth] : false;
			size_t adv = 0;
			bool unb = regex_quant_unbounded(p + 1, &adv);
			if(grp && unb)
				found = true;
			else if(grp && depth > 0)
				has_backref[depth - 1] = true;
			p += 1 + adv;
			continue;
		}
		p++;
	}

	if(has_backref != NULL)
		free(has_backref);
	return found;
}

// TRE copies every bounded repetition before it builds the automaton, so
// nested bounds multiply, and optional parts or alternatives grow its position
// sets with each copy. Up to these limits compiling takes some 40 MB at most
#define REGEX_MAX_EXPANDED 16384u
#define REGEX_MAX_WORK (1u << 19)
// Estimates saturate here, far above both limits
#define REGEX_SAT ((size_t)1 << 30)

// Estimated size of a subexpression as TRE compiles it
struct regex_size {
	size_t atoms;   // literals, zero-width atoms and bracket items
	size_t first;   // entries of the set of positions it can start with
	size_t starts;  // positions in that set
	size_t last;    // entries of the set of positions it can end with
	size_t last_sq; // sum of the squared entries per position in that set
	size_t work;    // nodes, set entries and transitions TRE allocates
	bool nullable;
};

// A group being parsed: the union of its finished branches, the current
// branch up to its last piece, and that piece, which repetitions apply to
struct regex_frame {
	struct regex_size alt, cat, piece;
	bool has_alt, has_cat, has_piece, submatch;
};

static size_t regex_add(const size_t a, const size_t b)
{
	return a + b < REGEX_SAT ? a + b : REGEX_SAT;
}

static size_t regex_mul(const size_t a, const size_t b)
{
	return b == 0 || a < REGEX_SAT / b ? a * b : REGEX_SAT;
}

// An atom of n items sharing one position, e.g. a bracket expression or a
// letter in both cases. TRE unites the items pairwise, and every union keeps
// copies of both sets
static struct regex_size regex_atom(const size_t n)
{
	return (struct regex_size){ .atoms = n, .first = n, .starts = 1, .last = n,
	                            .last_sq = regex_mul(n, n), .work = regex_mul(n, n + 1) };
}

// Transitions from every end of a to every start of b. TRE allocates one per
// pair of entries, and it finds the next free one for a position by walking
// all it already has, which takes long for a position with many entries
static size_t regex_trans(const struct regex_size *a, const struct regex_size *b)
{
	return regex_add(regex_mul(a->last, b->first), regex_mul(a->last_sq, b->starts));
}

// An empty atom, an assertion or an approximate matching parameter
static const struct regex_size regex_zero = { .atoms = 1, .work = 1, .nullable = true };

static struct regex_size regex_cat(const struct regex_size *a, const struct regex_size *b)
{
	struct regex_size r = {
		.atoms = regex_add(a->atoms, b->atoms),
		.first = a->nullable ? regex_add(a->first, b->first) : a->first,
		.starts = a->nullable ? regex_add(a->starts, b->starts) : a->starts,
		.last = b->nullable ? regex_add(a->last, b->last) : b->last,
		.last_sq = b->nullable ? regex_add(a->last_sq, b->last_sq) : b->last_sq,
		.nullable = a->nullable && b->nullable
	};
	// A nullable side gets new sets, and tre_match_empty() walks it
	r.work = regex_add(regex_add(a->work, b->work), regex_trans(a, b));
	if(a->nullable)
		r.work = regex_add(r.work, regex_add(r.first, a->atoms));
	if(b->nullable)
		r.work = regex_add(r.work, regex_add(r.last, b->atoms));
	return r;
}

static struct regex_size regex_union(const struct regex_size *a, const struct regex_size *b)
{
	struct regex_size r = {
		.atoms = regex_add(a->atoms, b->atoms),
		.first = regex_add(a->first, b->first),
		.starts = regex_add(a->starts, b->starts),
		.last = regex_add(a->last, b->last),
		.last_sq = regex_add(a->last_sq, b->last_sq),
		.nullable = a->nullable || b->nullable
	};
	r.work = regex_add(regex_add(a->work, b->work), regex_add(r.first, r.last));
	return r;
}

// p{min,max}, max < 0 without upper bound, expanded like tre_expand_ast():
// min copies followed by a looping copy or by nested optional ones
static struct regex_size regex_repeat(const struct regex_size *p, const int min, const int max)
{
	if(min == 0 && max == 0)
		return regex_zero;

	// A loop adds transitions from its end back to its start
	struct regex_size tail = *p;
	if(max < 0)
		tail.work = regex_add(tail.work, regex_trans(p, p));
	if(min == 0)
		tail.nullable = true;
	if(min <= 1 && max <= 1)
		return tail;

	struct regex_size r = *p;
	for(int i = 1; i < min; i++)
		r = regex_cat(&r, p);
	if(max == min)
		return r;

	tail.nullable = true;
	for(int i = min + 1; i < max; i++)
	{
		tail = regex_cat(p, &tail);
		tail.nullable = true;
	}
	return min == 0 ? tail : regex_cat(&r, &tail);
}

static void regex_end_piece(struct regex_frame *f)
{
	if(f->has_piece)
		f->cat = f->has_cat ? regex_cat(&f->cat, &f->piece) : f->piece;
	f->has_cat |= f->has_piece;
	f->has_piece = false;
}

static void regex_add_piece(struct regex_frame *f, const struct regex_size *piece)
{
	regex_end_piece(f);
	f->piece = *piece;
	f->has_piece = true;
}

static void regex_end_branch(struct regex_frame *f)
{
	regex_end_piece(f);
	const struct regex_size *branch = f->has_cat ? &f->cat : &regex_zero;
	f->alt = f->has_alt ? regex_union(&f->alt, branch) : *branch;
	f->has_alt = true;
	f->has_cat = false;
}

// Count the items TRE makes of a bracket expression, p points behind the '['.
// A letter counts twice for its other case, a class as up to four ranges.
// Returns NULL for a malformed expression, regcomp() reports it
static const char *regex_bracket(const char *p, size_t *items)
{
	// A complement has at most one range more
	*items = *p == '^';
	p += *items;
	const char *start = p;
	while(*p != ']' || p == start)
	{
		if(*p == '\0' || (*p == '[' && (p[1] == '.' || p[1] == '=')))
			return NULL;
		if(p[1] == '-' && p[2] != '\0' && p[2] != ']')
		{
			// One more for each case the range has letters of
			const unsigned char lo = p[0], hi = p[2];
			*items += 1u + (lo <= 'z' && hi >= 'a') + (lo <= 'Z' && hi >= 'A');
			p += 3;
		}
		else if(*p == '[' && p[1] == ':')
		{
			const char *end = strchr(p + 2, ':');
			if(end == NULL || end[1] != ']')
				return NULL;
			*items += 4;
			p = end + 2;
		}
		else
			*items += isalpha((unsigned char)*p++) ? 2 : 1;
	}
	return p + 1;
}

// A repetition count, -1 without digits. TRE refuses more than RE_DUP_MAX
static int regex_count(const char **p)
{
	int n = -1;
	for(; **p >= '0' && **p <= '9'; (*p)++)
		if(n <= RE_DUP_MAX)
			n = 10 * (n < 0 ? 0 : n) + (**p - '0');
	return n;
}

// Parse "{min,max}" behind p, TRE's approximate matching parameters may follow
// the counts. Returns NULL without a closing brace
static const char *regex_bound(const char *p, int *min, int *max, bool *approx)
{
	*min = *max = regex_count(&p);
	if(*p == ',')
	{
		p++;
		*min = *min < 0 ? 0 : *min;
		*max = regex_count(&p);
	}
	*approx = *p != '}';
	if(*min < 0)
		*min = *max = 1;
	p = strchr(p, '}');
	return p != NULL ? p + 1 : NULL;
}

// Return why compiling this pattern would take too much memory, or NULL. The
// estimate follows TRE's parser and tre_expand_ast(), it errs on the large side
const char *regex_too_complex(const char *re)
{
	// One frame per open group, frame 0 is the whole pattern
	size_t nframes = 1;
	for(const char *c = re; *c != '\0'; c++)
		if(*c == '(')
			nframes++;
	struct regex_frame *frames = calloc(nframes, sizeof(*frames));
	if(frames == NULL)
		return "Out of memory";

	// TRE's group depth. A flags group "(?i)" or a comment opens a frame that
	// the enclosing group's ')' closes, but it does not count
	size_t top = 0, depth = 0;
	bool expanded = false, backref = false;
	const char *p = re;
	while(*p != '\0')
	{
		struct regex_frame *f = &frames[top];
		const char c = *p++;
		struct regex_size atom = regex_atom(1);
		if(c == '(')
		{
			// TRE's extensions are flags, a comment or "(?:"
			const bool submatch = *p != '?';
			if(!submatch)
			{
				p += strspn(p + 1, "inrU-") + 1;
				if(*p == '#')
					p = strchr(p, ')');
				if(p == NULL || (*p != ':' && *p != ')'))
					break;
				depth += *p++ == ':';
			}
			depth += submatch;
			memset(&frames[++top], 0, sizeof(*frames));
			frames[top].submatch = submatch;
			continue;
		}
		else if(c == ')' && depth > 0)
		{
			depth--;
			regex_end_branch(f);
			// TRE may put an empty atom in front of a submatch
			atom = f->submatch ? regex_cat(&regex_zero, &f->alt) : f->alt;
			f = &frames[--top];
		}
		else if(c == '|')
		{
			regex_end_branch(f);
			continue;
		}
		else if(c == '*' || c == '+' || c == '?' || c == '{')
		{
			int min = c == '+', max = c == '?' ? 1 : -1;
			bool approx = false;
			if(c == '{' && (p = regex_bound(p, &min, &max, &approx)) == NULL)
				break;
			expanded |= min > 1 || max > 1;
			// A repetition without an atom in front repeats an empty one
			if(!f->has_piece)
				regex_add_piece(f, &regex_zero);
			f->piece = regex_repeat(&f->piece, min, max);
			// Parameter nodes enclose an approximate repetition
			if(approx)
			{
				f->piece = regex_cat(&regex_zero, &f->piece);
				f->piece = regex_cat(&f->piece, &regex_zero);
			}
			// A trailing '?' makes the repetition minimal
			p += *p == '?';
			continue;
		}
		else if(c == '[')
		{
			size_t items = 0;
			if((p = regex_bracket(p, &items)) == NULL)
				break;
			atom = regex_atom(items);
		}
		else if(c == '^' || c == '$')
			atom = regex_zero;
		else if(c == '.' || isalpha((unsigned char)c))
			atom = regex_atom(2);
		else if(c == '\\')
		{
			const char e = *p++;
			if(e == '\0')
				break;
			if(e == 'Q')
			{
				// Literal text up to "\E" or the end of the pattern, a
				// repetition behind it repeats an empty atom
				const char *end = strstr(p, "\\E");
				for(; *p != '\0' && p != end; p++)
				{
					atom = regex_atom(isalpha((unsigned char)*p) ? 2 : 1);
					regex_add_piece(f, &atom);
				}
				regex_end_piece(f);
				p += end != NULL ? 2 : 0;
				continue;
			}
			if(e == 'b' || e == 'B' || e == '<' || e == '>')
				atom = regex_zero;
			else if(e >= '0' && e <= '9')
				backref = true;
			else if(strchr("wWsSdD", e) != NULL)
				atom = regex_atom(5);
			else if(e == 'x' && *p == '{')
			{
				if((p = strchr(p, '}')) == NULL)
					break;
				p++;
			}
			else if(e == 'x')
				for(int i = 0; i < 2 && isxdigit((unsigned char)*p); i++)
					p++;
		}
		regex_add_piece(f, &atom);
	}

	// Close what is still open, regcomp() reports unbalanced groups
	while(true)
	{
		regex_end_branch(&frames[top]);
		if(top == 0)
			break;
		top--;
		regex_add_piece(&frames[top], &frames[top + 1].alt);
	}
	const struct regex_size total = frames[0].alt;
	free(frames);

	// Back-references make TRE tag the submatches, and the tags attached to
	// set entries and transitions take several times their memory
	const size_t work = backref ? regex_mul(total.work, 4) : total.work;
	if(total.atoms <= REGEX_MAX_EXPANDED && work <= REGEX_MAX_WORK)
		return NULL;
	return expanded ? "Repetitions expand too much" : "Regex is too complex";
}

bool compile_regex(const char *regexin, regexData *regex, char **message)
{
	// Extract possible Pi-hole extensions
	char *rgxbuf = calloc(strlen(regexin) + 1u, sizeof(char));
	// Parse special FTL syntax if present
	if(strstr(regexin, FTL_REGEX_SEP) != NULL)
	{
		char *buf = strdup(regexin);
		// Extract regular expression pattern in front of FTL-specific syntax
		char *saveptr = NULL;
		char *part = strtok_r(buf, FTL_REGEX_SEP, &saveptr);
		if(part != NULL)
			strncpy(rgxbuf, part, strlen(part));

		// Analyze FTL-specific parts
		while((part = strtok_r(NULL, FTL_REGEX_SEP, &saveptr)) != NULL)
		{
			char extra[256] = { 0 };
			// options like
			// - ";querytype=A" (only match type A queries)
			// - ";querytype=!AAAA" (match everything but AAAA queries)
			// - ";querytype=A,AAAA" (match only A and AAAA queries)
			// - ";querytype=!A,AAAA" (match everything but A and AAAA queries)
			if(sscanf(part, "querytype=%255s", extra))
			{
				// Warn if specified more than one querytype option
				if(regex->ext.query_type != 0)
				{
					*message = strdup("Overwriting previous querytype setting (multiple \"querytype=...\" found)");
					if(regex->ext.cname_target != NULL)
						free(regex->ext.cname_target);
					free(buf);
					free(rgxbuf);
					return false;
				}

				// Check if the first letter is a "!"
				// This means that the query type matching is inverted
				bool inverted = false;
				if(extra[0] == '!')
				{
					// Set inverted mode (will be applied
					// after parsing all query types)
					inverted = true;

					// Remove the "!" from the string
					memmove(extra, extra+1, strlen(extra));
				}

				// Split input string into individual query types
				char *saveptr2 = NULL;
				char *token = strtok_r(extra, ",", &saveptr2);
				while(token != NULL)
				{
					// Test input string against all implemented query types
					for(enum query_type type = TYPE_A; type < TYPE_MAX; type++)
					{
						// Check for querytype
						const char *qtype = get_query_type_str(type, NULL, NULL);
						if(strcasecmp(token, qtype) == 0)
						{
							regex->ext.query_type ^= 1 << type;
							break;
						}
					}

					// Get next token
					token = strtok_r(NULL, ",", &saveptr2);
				}

				// Check if we found a valid query type
				if(regex->ext.query_type == 0)
				{
					if(asprintf(message, "Unknown querytype \"%s\"", extra) < 1)
							log_err("Memory allocation failed in compile_regex()");
					if(regex->ext.cname_target != NULL)
						free(regex->ext.cname_target);
					free(buf);
					free(rgxbuf);
					return false;
				}

				// Invert query types if requested
				if(inverted)
					regex->ext.query_type = ~regex->ext.query_type;

				if(regex->ext.query_type != 0 && config.debug.regex.v.b)
				{
					log_debug(DEBUG_REGEX, "    Hint: This regex matches only specific query types:");
					for(enum query_type type = TYPE_A; type < TYPE_MAX; type++)
					{
						if(regex->ext.query_type & (1 << type))
						{
							const char *qtype = get_query_type_str(type, NULL, NULL);
							log_debug(DEBUG_REGEX, "      - %s", qtype);
						}
					}
				}
			}
			// option: ";invert"
			else if(strcasecmp(part, "invert") == 0)
			{
				regex->ext.inverted = true;

				// Debug output
				log_debug(DEBUG_REGEX, "   This regex will match in inverted mode.");
			}
			// options ";reply=NXDOMAIN", etc.
			else if(sscanf(part, "reply=%255s", extra))
			{
				// Test input string against all implemented reply types
				const char *type = "";
				if(strcasecmp(extra, "NODATA") == 0)
				{
					type = "NODATA";
					regex->ext.reply = REPLY_NODATA;
				}
				else if(strcasecmp(extra, "NXDOMAIN") == 0)
				{
					type = "NXDOMAIN";
					regex->ext.reply = REPLY_NXDOMAIN;
				}
				else if(strcasecmp(extra, "REFUSED") == 0)
				{
					type = "REFUSED";
					regex->ext.reply = REPLY_REFUSED;
				}
				else if(strcasecmp(extra, "IP") == 0)
				{
					type = "IP";
					regex->ext.reply = REPLY_IP;
				}
				else if(inet_pton(AF_INET, extra, &regex->ext.addr4) == 1)
				{
					// Custom IPv4 target
					type = extra;
					regex->ext.reply = REPLY_IP;
					regex->ext.custom_ip4 = true;
				}
				else if(inet_pton(AF_INET6, extra, &regex->ext.addr6) == 1)
				{
					// Custom IPv6 target
					type = extra;
					regex->ext.reply = REPLY_IP;
					regex->ext.custom_ip6 = true;
				}
				else if(strcasecmp(extra, "NONE") == 0)
				{
					type = "NONE";
					regex->ext.reply = REPLY_NONE;
				}
				else if(strncasecmp(extra, "CNAME", 4) == 0)
				{
					type = "CNAME";
					regex->ext.reply = REPLY_CNAME;
					// Check if "CNAME" is followed by a comma and a domain name
					char *comma = strchr(extra, ',');
					if(comma != NULL)
					{
						// Skip comma
						comma++;

						// Copy domain name into buffer
						if(regex->ext.cname_target != NULL)
							free(regex->ext.cname_target);
						regex->ext.cname_target = strdup(comma);
						if(regex->ext.cname_target == NULL)
						{
							log_err("Memory allocation failed in compile_regex()");
							free(buf);
							free(rgxbuf);
							return false;
						}
					}
					else
					{
						if(asprintf(message, "Missing domain name for CNAME reply") < 1)
							log_err("Memory allocation failed in compile_regex()");
						if(regex->ext.cname_target != NULL)
							free(regex->ext.cname_target);
						free(buf);
						free(rgxbuf);
						return false;
					}
				}
				else
				{
					if(asprintf(message, "Unknown reply type \"%s\"", extra) < 1)
						log_err("Memory allocation failed in compile_regex()");
					if(regex->ext.cname_target != NULL)
						free(regex->ext.cname_target);
					free(buf);
					free(rgxbuf);
					return false;
				}

				// Debug output
				if(regex->ext.reply != REPLY_UNKNOWN)
					log_debug(DEBUG_REGEX, "   This regex will result in a custom reply: %s", type);
			}
			else
			{
				if(asprintf(message, "Invalid regex option \"%s\"", part) < 1)
					log_err("Memory allocation failed in compile_regex()");
				if(regex->ext.cname_target != NULL)
					free(regex->ext.cname_target);
				free(buf);
				free(rgxbuf);
				return false;
			}
		}
		free(buf);
	}
	else
	{
		// Copy entire input string into buffer
		strcpy(rgxbuf, regexin);
	}

	// Reject back-references inside an unbounded repetition before compiling;
	// such a pattern can hang TRE's backtracking matcher on the DNS path.
	if(regex_backref_in_unbounded_repeat(rgxbuf))
	{
		*message = strdup("Back-reference inside an unbounded repetition is not supported");
		regex->available = false;
		if(regex->ext.cname_target != NULL)
			free(regex->ext.cname_target);
		free(rgxbuf);
		return false;
	}

	// Refuse patterns TRE would need too much memory for
	const char *too_complex = regex_too_complex(rgxbuf);
	if(too_complex != NULL)
	{
		*message = strdup(too_complex);
		regex->available = false;
		if(regex->ext.cname_target != NULL)
			free(regex->ext.cname_target);
		free(rgxbuf);
		return false;
	}

	// We use the extended RegEx flavor (ERE) and specify that matching should
	// always be case INsensitive
	const int errcode = regcomp(&regex->regex, rgxbuf, REG_EXTENDED | REG_ICASE | REG_NOSUB);
	if(errcode != 0)
	{
		// Get error string and log it
		(void) regerror (errcode, &regex->regex, regex_msg, sizeof(regex_msg));
		*message = strdup(regex_msg);
		regex->available = false;
		if(regex->ext.cname_target != NULL)
			free(regex->ext.cname_target);
		free(rgxbuf);
		return false;
	}

	// Store compiled regex string in buffer
	regex->string = strdup(regexin);
	regex->available = true;

	free(rgxbuf);
	return true;
}

// Check if the regex is assigned to any of the given groups
static bool __attribute__((pure)) regex_in_groups(const regexData *regex, const int32_t *group_ids, const int group_count)
{
	for(unsigned int i = 0; i < regex->num_groups; i++)
		for(int j = 0; j < group_count; j++)
			if(regex->groups[i] == group_ids[j])
				return true;

	return false;
}

static int match_regex(const char *input, DNSCacheData *dns_cache, const int clientID,
                       const enum regex_type regexid, const bool regextest, cJSON *json)
{
	int match_idx = -1;
#ifdef USE_TRE_REGEX
	regmatch_t match[1] = {}; // This also disables any sub-matching
#endif

	// Check if we need to recompile regex because they were changed in
	// another fork. If this is the case, reload everything (regex
	// themselves as well as per-client enabled/disabled state)
	if(regex_change != counters->regex_change)
	{
		log_info("Reloading externally changed regular expressions");
		read_regex_from_database();
	}

	// Groups of this client, a regex applies if it is in any of them.
	// clientID == -1 means "check all regex" (testing mode)
	int group_count = 0;
	const int32_t *group_ids = NULL;
	if(clientID >= 0)
	{
		const clientsData *client = getClient(clientID, true);
		if(client != NULL)
			group_ids = getintarray(client->groupspos, &group_count);
	}

	// Loop over all configured regex filters of this type
	for(unsigned int index = 0; index < num_regex[regexid]; index++)
	{
		regexData *regex = &get_regex_ptr(regexid)[index];
		// Only check regex which have been successfully compiled ...
		if(!regex->available)
		{
			log_debug(DEBUG_REGEX, "Regex %s (%u, DB ID %d) is NOT AVAILABLE (compilation error)",
			          regextype[regexid], index, regex->database_id);
			continue;
		}
		// ... and are enabled for this client
		// We allow clientID = -1 to get all regex (for testing)
		if(clientID >= 0 && !regex_in_groups(regex, group_ids, group_count))
		{
			if(config.debug.regex.v.b)
			{
				clientsData *client = getClient(clientID, true);
				if(client != NULL)
				{
					log_debug(DEBUG_REGEX, "Regex %s (%u, DB ID %d) \"%s\" NOT ENABLED for client %s",
					          regextype[regexid], index, regex->database_id,
					          regex->string, getstr(client->ippos));
				}
			}
			continue;
		}

		// Check query type filtering before running the expensive regex
		// engine. This is a simple bitmask check that can skip the
		// entire regexec() call when the query type doesn't match.
		if(regex->ext.query_type != 0 && dns_cache != NULL &&
		   !(regex->ext.query_type & (1 << dns_cache->query_type)))
		{
			log_debug(DEBUG_REGEX, "Regex %s (%u, DB ID %i) SKIPPED: \"%s\" vs. \"%s\""
			                       " (query type mismatch)",
			          regextype[regexid], index, regex->database_id,
			          input, regex->string);
			continue;
		}

		// Try to match the compiled regular expression against input
#ifdef USE_TRE_REGEX
		int retval = tre_regexec(&regex->regex, input, 0, match, 0);
#else
		int retval = regexec(&regex->regex, input, 0, NULL, 0);
#endif
		// regexec() returns REG_OK for a successful match or REG_NOMATCH for failure.
		if ((retval == REG_OK && !regex->ext.inverted) ||
		    (retval == REG_NOMATCH && regex->ext.inverted))
		{
			// Check possible additional regex settings
			if(dns_cache != NULL)
			{
				// Set the reply type this regex forces (REPLY_UNKNOWN
				// when it carries no reply option)
				dns_cache->force_reply = regex->ext.reply;

				// Store CNAME target in the shared string pool so the
				// position can be shared safely across process boundaries.
				// A raw heap pointer cannot be stored in SHM since it is
				// only valid in the process that wrote it.
				// 0 = this regex has no CNAME target
				dns_cache->cname_strpos = regex->ext.cname_target != NULL ? addstr(regex->ext.cname_target) : 0;
			}

			// Match, return true
			match_idx = regex->database_id;

			// Print match message when in regex debug mode
			log_debug(DEBUG_REGEX, "Regex %s (%u, DB ID %i) >> MATCH: \"%s\" vs. \"%s\"",
			          regextype[regexid], index, regex->database_id,
			          input, regex->string);

			if(regextest)
			{
				if(regexid == REGEX_CLI)
				{
					// CLI provided regular expression
					log_info("    %s%s%s matches",
					cli_bold(), regex->string, cli_normal());
				}
				else if(regexid == REGEX_DENY)
				{
					// Database-sourced regular expression
					log_info("    %s%s%s matches (regex blacklist, DB ID %i)",
					cli_bold(), regex->string, cli_normal(),
					regex->database_id);
				}
				else if(regexid == REGEX_ALLOW)
				{
					// Database-sourced regular expression
					log_info("    %s%s%s matches (regex whitelist, DB ID %i)",
					cli_bold(), regex->string, cli_normal(),
					regex->database_id);
				}

				// Check query type filtering
				if(regex->ext.query_type != 0)
				{
					log_info("    Hint: This regex matches only specific query types:");
					for(enum query_type type = TYPE_A; type < TYPE_MAX; type++)
					{
						if(regex->ext.query_type & (1 << type))
						{
							const char *qtype = get_query_type_str(type, NULL, NULL);
							log_info("      - %s", qtype);
						}
					}
				}

				// Check inversion
				if(regex->ext.inverted)
				{
					log_info("    Hint: This regex is inverted");
				}

				// Check special reply type
				if(regex->ext.reply != REPLY_UNKNOWN)
				{
					const char *replystr = get_query_reply_str(regex->ext.reply);
					log_info("    Hint: This regex forces reply type %s", replystr);
				}

			}
			else if(json != NULL)
			{
				// Add match to JSON array
				cJSON_AddItemToArray(json, cJSON_CreateNumber(regex->database_id));
			}
			else
			{
				// Only check the first match when not in regex-test mode
				break;
			}
		}

		// Print no match message when in regex debug mode
		if(match_idx == -1)
		{
			log_debug(DEBUG_REGEX, "Regex %s (FTL %u, DB %i) NO match: \"%s\" (input) vs. \"%s\" (regex)",
			          regextype[regexid], index, regex->database_id, input, regex->string);
		}
	}

	// Return match_idx (-1 if there was no match)
	return match_idx;
}

bool in_regex(const char *domain, DNSCacheData *dns_cache, const int clientID, const enum regex_type regexid)
{
	// For performance reasons, the regex evaluations is executed only if the
	// exact whitelist lookup does not deliver a positive match. This is an
	// optimization as the database lookup will most likely hit (a) more domains
	// and (b) will be faster (given a sufficiently large number of regex
	// whitelisting filters).
	const int regex_id = match_regex(domain, dns_cache, clientID, regexid, false, NULL);
	if(regex_id != -1)
	{
		// We found a match
		dns_cache->list_id = regex_id;
		return true;
	}

	return false;
}

// A regex CNAME target and its addresses, looked up outside the lock or kept
// across a reload of the regex
struct cname_job {
	enum regex_type regexid;
	unsigned int index;
	int database_id;
	char *target;
	bool want4, want6;
	bool resolved4, resolved6;
	bool gone4, gone6;
	struct in_addr addr4;
	struct in6_addr addr6;
};

// getaddrinfo() found that the name has no address of the asked family
static bool no_address(const int rc)
{
#ifdef EAI_NODATA
	if(rc == EAI_NODATA)
		return true;
#endif
	return rc == EAI_NONAME;
}

// Resolve CNAME targets for regex entries. getaddrinfo() can block for long, so
// the targets are copied under the lock, resolved without it, and only stored if
// no list reload replaced the regex in between
void resolve_regex_cnames(void)
{
	struct cname_job *jobs = NULL;
	unsigned int num_jobs = 0, max_jobs = 0;

	lock_shm();
	const unsigned int generation = counters->regex_change;
	// Loop over all regex types
	for(enum regex_type regexid = REGEX_DENY; regexid < REGEX_MAX; regexid++)
	{
		// Get pointer to regex data
		regexData *regex = get_regex_ptr(regexid);

		// Skip if no regex of this type are available
		if(regex == NULL)
			continue;

		// Loop over entries with this regex type
		for(unsigned int index = 0; index < num_regex[regexid]; index++)
		{
			// Check if this regex has a CNAME target
			if(!regex[index].available || regex[index].ext.cname_target == NULL)
				continue;

			// An address given with ;reply=<IP> is kept
			const bool want4 = !regex[index].ext.custom_ip4 || regex[index].ext.resolved_ip4;
			const bool want6 = !regex[index].ext.custom_ip6 || regex[index].ext.resolved_ip6;
			if(!want4 && !want6)
				continue;

			// Grow geometrically, the lock is held while collecting
			if(num_jobs == max_jobs)
			{
				const unsigned int grow_to = max_jobs > 0 ? 2 * max_jobs : 8;
				struct cname_job *grown = realloc(jobs, grow_to * sizeof(*jobs));
				if(grown == NULL)
				{
					log_err("Memory allocation failed in resolve_regex_cnames()");
					break;
				}
				jobs = grown;
				max_jobs = grow_to;
			}
			memset(&jobs[num_jobs], 0, sizeof(jobs[num_jobs]));
			jobs[num_jobs].target = strdup(regex[index].ext.cname_target);
			if(jobs[num_jobs].target == NULL)
			{
				log_err("Memory allocation failed in resolve_regex_cnames()");
				break;
			}
			jobs[num_jobs].regexid = regexid;
			jobs[num_jobs].index = index;
			jobs[num_jobs].database_id = regex[index].database_id;
			jobs[num_jobs].want4 = want4;
			jobs[num_jobs].want6 = want6;
			num_jobs++;
		}
	}
	unlock_shm();

	// No regex has a CNAME target
	if(jobs == NULL)
		return;

	for(unsigned int i = 0; !killed && i < num_jobs; i++)
	{
		struct cname_job *job = &jobs[i];
		log_debug(DEBUG_REGEX, "Resolving CNAME target \"%s\" for regex filter %i",
		          job->target, job->database_id);

		// Prepare hints for getaddrinfo()
		struct addrinfo hints;
		memset(&hints, 0, sizeof(hints));
		hints.ai_family = AF_INET;
		hints.ai_socktype = SOCK_STREAM;

		// Resolve CNAME target to IPv4 address using getaddrinfo()
		// EAI_AGAIN when not looked up keeps the address
		struct addrinfo *result = NULL;
		const int rc4 = job->want4 ? getaddrinfo(job->target, NULL, &hints, &result) : EAI_AGAIN;
		if(rc4 == 0)
		{
			if(result->ai_family == AF_INET)
			{
				job->resolved4 = true;
				struct sockaddr_in *addr_in = (void *)result->ai_addr;
				memcpy(&job->addr4, &addr_in->sin_addr, sizeof(job->addr4));
				char buffer[INET_ADDRSTRLEN];
				log_debug(DEBUG_REGEX, "Resolved CNAME target \"%s\" to IPv4 address %s for regex filter %i",
				          job->target, inet_ntop(AF_INET, &job->addr4, buffer, INET_ADDRSTRLEN), job->database_id);
			}
			freeaddrinfo(result);
		}
		job->gone4 = no_address(rc4);

		// Prepare hints for getaddrinfo()
		hints.ai_family = AF_INET6;

		// Resolve CNAME target to IPv6 address using getaddrinfo()
		result = NULL;
		const int rc6 = job->want6 ? getaddrinfo(job->target, NULL, &hints, &result) : EAI_AGAIN;
		if(rc6 == 0)
		{
			if(result->ai_family == AF_INET6)
			{
				job->resolved6 = true;
				struct sockaddr_in6 *addr_in = (void *)(result->ai_addr);
				memcpy(&job->addr6, &addr_in->sin6_addr, sizeof(job->addr6));
				char buffer[INET6_ADDRSTRLEN];
				log_debug(DEBUG_REGEX, "Resolved CNAME target \"%s\" to IPv6 address %s for regex filter %i",
				          job->target, inet_ntop(AF_INET6, &job->addr6, buffer, INET6_ADDRSTRLEN), job->database_id);
			}
			freeaddrinfo(result);
		}
		job->gone6 = no_address(rc6);
	}

	lock_shm();
	if(counters->regex_change == generation)
	{
		for(unsigned int i = 0; i < num_jobs; i++)
		{
			const struct cname_job *job = &jobs[i];
			regexData *regex = get_regex_ptr(job->regexid);
			if(regex == NULL || job->index >= num_regex[job->regexid] ||
			   regex[job->index].database_id != job->database_id)
				continue;

			if(job->resolved4)
			{
				regex[job->index].ext.custom_ip4 = true;
				regex[job->index].ext.resolved_ip4 = true;
				memcpy(&regex[job->index].ext.addr4, &job->addr4, sizeof(job->addr4));
			}
			else if(job->gone4 && regex[job->index].ext.resolved_ip4)
			{
				// The target has no IPv4 address any more
				regex[job->index].ext.custom_ip4 = false;
				regex[job->index].ext.resolved_ip4 = false;
			}
			if(job->resolved6)
			{
				regex[job->index].ext.custom_ip6 = true;
				regex[job->index].ext.resolved_ip6 = true;
				memcpy(&regex[job->index].ext.addr6, &job->addr6, sizeof(job->addr6));
			}
			else if(job->gone6 && regex[job->index].ext.resolved_ip6)
			{
				// The target has no IPv6 address any more
				regex[job->index].ext.custom_ip6 = false;
				regex[job->index].ext.resolved_ip6 = false;
			}
		}
	}
	else
	{
		// The regex were reloaded while resolving, resolve the new ones
		set_event(RESOLVE_NEW_HOSTNAMES);
	}
	unlock_shm();

	for(unsigned int i = 0; i < num_jobs; i++)
		free(jobs[i].target);
	free(jobs);
}

void free_regex(void)
{
	// Return early if we don't use any regex filters
	if(allow_regex == NULL &&
	    deny_regex == NULL)
	{
		log_debug(DEBUG_DATABASE, "Not using any regex filters, nothing to free or reset");
		return;
	}

	// Free regex datastructure
	// Loop over regex types
	for(enum regex_type regexid = REGEX_DENY; regexid < REGEX_MAX; regexid++)
	{
		regexData *regex = get_regex_ptr(regexid);

		// Reset counter for number of regex
		const unsigned int oldcount = num_regex[regexid];
		num_regex[regexid] = 0;

		// Exit early if the regex has already been freed (or has never been used)
		if(regex == NULL)
			continue;

		log_debug(DEBUG_DATABASE, "Going to free %u entries in %s regex struct",
		          oldcount, regextype[regexid]);

		// Loop over entries with this regex type
		for(unsigned int index = 0; index < oldcount; index++)
		{
			// Only a successfully compiled regex has to be freed
			if(regex[index].available)
				regfree(&regex[index].regex);

			// Also free buffered regex strings
			if(regex[index].string != NULL)
			{
				free(regex[index].string);
				regex[index].string = NULL;
			}

			// Also free buffered CNAME target (if any)
			if(regex[index].ext.cname_target != NULL)
			{
				free(regex[index].ext.cname_target);
				regex[index].ext.cname_target = NULL;
			}

			// Also free the list of groups (if any)
			if(regex[index].groups != NULL)
			{
				free(regex[index].groups);
				regex[index].groups = NULL;
			}
			regex[index].num_groups = 0;
		}

		log_debug(DEBUG_DATABASE, "Loop done, freeing regex pointer (%p)", regex);

		// Free array with regex datastructure
		free_regex_ptr(regexid);
	}
}

// Store the groups a regex is assigned to, given as a comma-separated list. A
// regex in no group applies to no client
static void set_regex_groups(regexData *regex, const char *groups)
{
	if(groups == NULL)
		return;

	unsigned int count = 1;
	for(const char *p = groups; *p != '\0'; p++)
		if(*p == ',')
			count++;

	regex->groups = calloc(count, sizeof(*regex->groups));
	if(regex->groups == NULL)
	{
		log_err("Memory allocation failed in set_regex_groups(), regex with DB ID %d applies to no client",
		        regex->database_id);
		return;
	}

	const char *p = groups;
	while(regex->num_groups < count)
	{
		char *end = NULL;
		regex->groups[regex->num_groups++] = (int32_t)strtol(p, &end, 10);
		if(*end != ',')
			break;
		p = end + 1;
	}
}

static void read_regex_table(const enum regex_type regexid)
{
	// Get table ID
	const enum gravity_tables tableID = (regexid == REGEX_DENY) ? REGEX_DENY_TABLE : REGEX_ALLOW_TABLE;

	log_debug(DEBUG_DATABASE, "Reading regex %s from database", regextype[regexid]);

	// Get number of lines in the regex table
	num_regex[regexid] = 0;
	const int count = gravityDB_count(tableID, false);

	if(count == 0)
	{
		return;
	}
	else if(count < 0)
	{
		log_warn("Database query failed, assuming there are no %s regex entries", regextype[regexid]);
		return;
	}

	// Allocate memory for regex
	regexData *regex = NULL;
	if(regexid == REGEX_DENY)
	{
		deny_regex = calloc(count, sizeof(regexData));
		regex = deny_regex;
	}
	else
	{
		allow_regex = calloc(count, sizeof(regexData));
		regex = allow_regex;
	}

	// Connect to regex table
	if(!gravityDB_getTable(tableID))
	{
		log_warn("read_regex_from_database(): Error getting %s regex table from database",
		         regextype[regexid]);
		return;
	}

	// Walk database table
	const char *regex_string = NULL;
	int rowid = 0;
	while((regex_string = gravityDB_getDomain(&rowid)) != NULL)
	{
		// Avoid buffer overflow if database table changed
		// since we counted its entries
		if(num_regex[regexid] >= (unsigned int)count)
		{
			log_warn("read_regex_table(%s) exiting early to avoid overflow (%u/%d).",
			         regextype[regexid], num_regex[regexid], count);
			break;
		}

		// Skip this entry if empty: an empty regex filter would match
		// anything anywhere and hence match all incoming regex_strings. A user
		// can still achieve this with a filter such as ".*", however empty
		// filters in the regex table are probably not expected to have such
		// an effect and would immediately lead to "blocking or allowing
		// the entire Internet"
		if(strlen(regex_string) < 1)
			continue;

		// Debug logging
		log_debug(DEBUG_REGEX, "Compiling %s regex %u (DB ID %i): %s",
		          regextype[regexid], num_regex[regexid], rowid, regex_string);

		const int index = num_regex[regexid]++;
		char *message = NULL;

		// Compile this regex
		if(!compile_regex(regex_string, &regex[index], &message) && message != NULL)
		{
			logg_regex_warning(regextype[regexid], message,
			                   rowid, regex_string);
			free(message);
		}

		// Store database ID
		regex[num_regex[regexid]-1].database_id = rowid;

		// Store the groups the regex applies to
		if(regex[index].available)
			set_regex_groups(&regex[index], gravityDB_getGroups());
	}

	// Finalize statement and close gravity database handle
	gravityDB_finalizeTable();

	// Debug logging
	log_debug(DEBUG_DATABASE, "Read %u %s regex entries",
	          num_regex[regexid],
	          regextype[regexid]);
}

// Copy the addresses looked up for CNAME targets before the regex are freed
static struct cname_job *keep_cname_addrs(unsigned int *num_kept)
{
	struct cname_job *kept = NULL;
	unsigned int max_kept = 0;
	*num_kept = 0;

	for(enum regex_type regexid = REGEX_DENY; regexid < REGEX_MAX; regexid++)
	{
		const regexData *regex = get_regex_ptr(regexid);
		if(regex == NULL)
			continue;

		for(unsigned int index = 0; index < num_regex[regexid]; index++)
		{
			const regexData *r = &regex[index];
			if(r->ext.cname_target == NULL || (!r->ext.resolved_ip4 && !r->ext.resolved_ip6))
				continue;

			if(*num_kept == max_kept)
			{
				const unsigned int grow_to = max_kept > 0 ? 2 * max_kept : 8;
				struct cname_job *grown = realloc(kept, grow_to * sizeof(*kept));
				if(grown == NULL)
				{
					log_err("Memory allocation failed in keep_cname_addrs()");
					return kept;
				}
				kept = grown;
				max_kept = grow_to;
			}

			struct cname_job *k = &kept[*num_kept];
			memset(k, 0, sizeof(*k));
			k->target = strdup(r->ext.cname_target);
			if(k->target == NULL)
			{
				log_err("Memory allocation failed in keep_cname_addrs()");
				return kept;
			}
			k->resolved4 = r->ext.resolved_ip4;
			k->resolved6 = r->ext.resolved_ip6;
			k->addr4 = r->ext.addr4;
			k->addr6 = r->ext.addr6;
			(*num_kept)++;
		}
	}

	return kept;
}

// Give the new regex the addresses kept for their CNAME target until it is
// looked up again. Frees the kept addresses
static void restore_cname_addrs(struct cname_job *kept, const unsigned int num_kept)
{
	if(kept == NULL)
		return;

	for(enum regex_type regexid = REGEX_DENY; regexid < REGEX_MAX; regexid++)
	{
		regexData *regex = get_regex_ptr(regexid);
		if(regex == NULL)
			continue;

		for(unsigned int index = 0; index < num_regex[regexid]; index++)
		{
			regexData *r = &regex[index];
			if(r->ext.cname_target == NULL)
				continue;

			for(unsigned int i = 0; i < num_kept; i++)
			{
				const struct cname_job *k = &kept[i];
				if(strcmp(k->target, r->ext.cname_target) != 0)
					continue;

				// An address given with ;reply=<IP> is kept, further
				// entries of the same target fill in the other family
				if(k->resolved4 && !r->ext.custom_ip4)
				{
					r->ext.custom_ip4 = true;
					r->ext.resolved_ip4 = true;
					r->ext.addr4 = k->addr4;
				}
				if(k->resolved6 && !r->ext.custom_ip6)
				{
					r->ext.custom_ip6 = true;
					r->ext.resolved_ip6 = true;
					r->ext.addr6 = k->addr6;
				}
			}
		}
	}

	for(unsigned int i = 0; i < num_kept; i++)
		free(kept[i].target);
	free(kept);
}

void read_regex_from_database(void)
{
	// Keep the addresses of CNAME targets: forked TCP workers cannot look
	// them up, and the main process does so only after the reload. A TCP
	// worker keeps the address it already had until it exits, also when the
	// target's address has changed since
	unsigned int num_kept = 0;
	struct cname_job *kept = keep_cname_addrs(&num_kept);

	// Free regex filters
	// This routine is safe to be called even when there
	// are no regex filters at the moment
	free_regex();

	// Start timer for regex compilation analysis
	timer_start(REGEX_TIMER);

	// Read and compile regex blacklist
	read_regex_table(REGEX_DENY);

	// Read and compile regex whitelist
	read_regex_table(REGEX_ALLOW);

	// Restore the addresses of CNAME targets that are still used
	restore_cname_addrs(kept, num_kept);

	// This process is now up to date with the shared regex generation
	regex_change = counters->regex_change;

	// Print message to FTL's log after reloading regex filters
	log_info("Compiled %u allow and %u deny regex for %u client%s in %.1f msec",
	         num_regex[REGEX_ALLOW], num_regex[REGEX_DENY],
	         counters->clients, counters->clients > 1 ? "s" : "",
	         timer_elapsed_msec(REGEX_TIMER));
}

int regex_test(const bool debug_mode, const bool quiet, const char *domainin, const char *regexin)
{
	// Prepare counters and regex memories
	counters = calloc(1, sizeof(countersStruct));
	// Disable terminal output during config config file parsing
	log_ctrl(false, false);

	// Process pihole-FTL.conf to get gravity.db path
	// Do not overwrite the file after reading it
	readFTLconf(&config, false);

	// Disable all debugging output if not explicitly in debug mode (CLI argument "d")
	if(!debug_mode)
		clear_debug_flags(); // No debug printing wanted
	// Re-enable terminal output
	log_ctrl(false, !quiet);

	int matchidx = -1;
	if(regexin == NULL)
	{
		// Read and compile regex lists from database
		log_info("%s Loading regex filters from database...", cli_info());
		timer_start(REGEX_TIMER);
		log_ctrl(false, true); // Temporarily re-enable terminal output for error logging
		read_regex_table(REGEX_DENY);
		read_regex_table(REGEX_ALLOW);
		log_ctrl(false, !quiet); // Re-apply quiet option after compilation
		log_info("    Compiled %u deny and %u allow regex in %.3f msec\n",
		     num_regex[REGEX_DENY], num_regex[REGEX_ALLOW],
		     timer_elapsed_msec(REGEX_TIMER));

		// Check user-provided domain against all loaded regular deny expressions
		log_info("%s Checking domain against deny regex...", cli_info());
		timer_start(REGEX_TIMER);
		int matchidx1 = match_regex(domainin, NULL, -1, REGEX_DENY, true, NULL);
		log_info("    Time: %.3f msec", timer_elapsed_msec(REGEX_TIMER));

		// Check user-provided domain against all loaded regular allow expressions
		log_info("%s Checking domain against allow regex...", cli_info());
		timer_start(REGEX_TIMER);
		int matchidx2 = match_regex(domainin, NULL, -1, REGEX_ALLOW, true, NULL);
		log_info("    Time: %.3f msec", timer_elapsed_msec(REGEX_TIMER));
		matchidx = MAX(matchidx1, matchidx2);

	}
	else
	{
		// Compile CLI regex
		log_info("%s Compiling regex filter...", cli_info());
		num_regex[REGEX_CLI] = 1;

		// Compile CLI regex
		timer_start(REGEX_TIMER);
		log_ctrl(false, true); // Temporarily re-enable terminal output for error logging
		char *message = NULL;
		if(!compile_regex(regexin, &cli_regex, &message) && message != NULL)
		{
			logg_regex_warning("CLI", message, 0, regexin);
			free(message);
			return 1;
		}
		log_ctrl(false, !quiet); // Re-apply quiet option after compilation
		log_info("    Compiled regex filter in %.3f msec\n", timer_elapsed_msec(REGEX_TIMER));

		// Check user-provided domain against user-provided regular expression
		log_info("Checking domain \"%s\"...", domainin);
		timer_start(REGEX_TIMER);
		matchidx = match_regex(domainin, NULL, -1, REGEX_CLI, true, NULL);
		if(matchidx == -1)
			log_info("    NO MATCH!");
		log_info("   Time: %.3f msec", timer_elapsed_msec(REGEX_TIMER));
	}

	// Return status 0 = MATCH, 1 = ERROR, 2 = NO MATCH
	return matchidx > -1 ? EXIT_SUCCESS : 2;
}

bool check_all_regex(const char *domainin, cJSON *json)
{
	// Check user-provided domain against all loaded regular expressions
	// (deny, allow, and CLI regex)
	cJSON *deny = cJSON_CreateArray();
	int matchidx1 = match_regex(domainin, NULL, -1, REGEX_DENY, false, deny);
	cJSON *allow = cJSON_CreateArray();
	int matchidx2 = match_regex(domainin, NULL, -1, REGEX_ALLOW, false, allow);
	int matchidx = MAX(matchidx1, matchidx2);

	// Add deny and allow regex matches to JSON object
	cJSON_AddItemToObject(json, "deny", deny);
	cJSON_AddItemToObject(json, "allow", allow);

	// Return true if domain matches any regular expression
	return matchidx > -1;
}

// Get internal ID of regex with this database ID
static int __attribute__ ((pure)) regex_id_from_database_id(const int dbID)
{
	// Get number of defined regular expressions
	unsigned int sum_regex = 0;
	for(unsigned int i = 0; i < REGEX_MAX; i++)
		sum_regex += num_regex[i];

	// Find internal ID of regular expression with this database ID
	for(unsigned int i = 0; i < sum_regex; i++)
	{
		regexData *regex = get_regex_ptr_from_id(i);
		if(regex == NULL)
			continue;
		if(regex->database_id == dbID)
			return i;
	}

	return -1;
}

// Return redirection addresses for a given blacklist regex (if specified)
bool regex_get_redirect(const int dbID, struct in_addr *addr4, struct in6_addr *addr6)
{
	// Check dbID for validity, return early if negative
	if(dbID < 0)
		return false;

	// Get internal regex ID from database regex ID
	const int regexID = regex_id_from_database_id(dbID);

	log_debug(DEBUG_REGEX, "Regex: %d (database) -> %d (internal)", dbID, regexID);

	// Check internal regex ID for validity, return early if negative
	if(regexID < 0)
		return false;

	// Get regex from regexID
	regexData *regex = get_regex_ptr_from_id(regexID);
	if(regex == NULL)
		return false;

	bool custom_addr = false;
	// Check for IPv4 redirect
	if(regex->ext.custom_ip4 && addr4 != NULL)
	{
		memcpy(addr4, &(regex->ext.addr4), sizeof(*addr4));
		custom_addr = true;
	}

	// Check for IPv6 redirect
	if(regex->ext.custom_ip6 && addr6 != NULL)
	{
		memcpy(addr6, &(regex->ext.addr6), sizeof(*addr6));
		custom_addr = true;
	}

	return custom_addr;
}
