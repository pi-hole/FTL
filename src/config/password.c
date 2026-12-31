/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Pi-hole password hashing
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
// open(), O_NOFOLLOW
#include <fcntl.h>
#include "log.h"
#include "config/config.h"
#include "password.h"
// genrandom() with fallback
#include "daemon.h"
// sleepms()
#include "timers.h"

// Randomness generator
#include "webserver/x509.h"

// writeFTLtoml()
#include "config/toml_writer.h"
// cluster_sync_lock()
#include "cluster/sync.h"
// lock_shm()
#include "shmem.h"

// crypto library
#include <nettle/sha2.h>
#include <nettle/base64.h>
#include <nettle/version.h>
#include <nettle/balloon.h>
// memeql_sec()
#include <nettle/memops.h>

// Salt length for balloon hashing
// The purpose of including salts is to modify the function used to hash each
// user's password so that each stored password hash will have to be attacked
// individually. The only security requirement is that they are unique per user,
// there is no benefit in them being unpredictable or difficult to guess.
//
// As a prime example, Linux uses 64 bits in the shadow password system. In
// 2023, using 128 bits should be sufficient for the foreseeable future.
#define SALT_LEN 16 // 16 bytes = 128 bits

// App password length
// The app password is a 256 bit password. This is a good balance between
// security and usability. It is long enough to be secure.
#define APPPW_LEN 32 // 32 bytes = 256 bits

// CLI password file and memory
// We store the password in plain memory. This is not a security issue as the
// memory is only accessible to the user running the FTL process. Anyone with
// sufficient access to the memory (ptrace, swapfile) would also have access to
// the password file. Leaking the password after exit is not a concern as a new
// password is generated on every start.
#define CLI_PW_FILE PIHOLE_INSTALL_DIR "/cli_pw"

// Cached content of CLUSTER_SECRET_FILE. Replaced from a webserver thread when
// this node joins a cluster, while the cluster thread and the other webserver
// threads are deriving keys from it
static char *cluster_pw = NULL;
static pthread_mutex_t cluster_pw_lock = PTHREAD_MUTEX_INITIALIZER;

// Publish a secret that is ready to be used. Every assignment goes through here
// so a reader never sees a pointer that is about to be freed
static bool publish_cluster_secret(char *secret)
{
	pthread_mutex_lock(&cluster_pw_lock);
	if(cluster_pw != NULL)
		free(cluster_pw);
	cluster_pw = secret;
	const bool okay = cluster_pw != NULL;
	pthread_mutex_unlock(&cluster_pw_lock);

	return okay;
}
static char *cli_password = NULL;

// Convert RAW data into hex representation
// Two hexadecimal digits are generated for each input byte.
void sha256_raw_to_hex(uint8_t *data, char *buffer)
{
	for (unsigned int i = 0; i < SHA256_DIGEST_SIZE; i++)
	{
		sprintf(buffer, "%02x", data[i]);
		buffer += 2;
	}
}

void body_sha256_hex(const char *data, const size_t len, char *out)
{
	uint8_t digest[SHA256_DIGEST_SIZE];
	struct sha256_ctx ctx;
	sha256_init(&ctx);
	sha256_update(&ctx, len, (const uint8_t *)data);
#if NETTLE_VERSION_MAJOR >= 4
	sha256_digest(&ctx, digest);
#else
	sha256_digest(&ctx, SHA256_DIGEST_SIZE, digest);
#endif
	sha256_raw_to_hex(digest, out);
}

// Compute the (single) SHA-256 hex digest of a NUL-terminated string.
//
// This is used to store and verify high-entropy API tokens (e.g. the
// Prometheus scrape token). Unlike user-chosen passwords, a 256-bit random
// token does not need the deliberately slow balloon hashing to resist brute
// force - it is infeasible to guess regardless. A fast digest keeps per-request
// verification cheap enough to run on every scrape, while still storing only a
// preimage-resistant hash at rest so a leaked pihole.toml does not reveal a
// usable token.
char *sha256_hex(const char *input)
{
	char response[2 * SHA256_DIGEST_SIZE + 1] = { 0 };
	uint8_t raw_response[SHA256_DIGEST_SIZE];
	struct sha256_ctx ctx;

	sha256_init(&ctx);
	sha256_update(&ctx,
	              strlen(input),
	              (const uint8_t*)input);

#if NETTLE_VERSION_MAJOR >= 4
	sha256_digest(&ctx, raw_response);
#else
	sha256_digest(&ctx, SHA256_DIGEST_SIZE, raw_response);
#endif
	sha256_raw_to_hex(raw_response, response);

	return strdup(response);
}

// Return true if the string is a valid lowercase SHA-256 hex digest, i.e.
// exactly 2*SHA256_DIGEST_SIZE (64) lowercase hexadecimal characters. This is
// the format produced by sha256_hex() and is used both to validate the
// Prometheus scrape token hash config item and to fail closed on a malformed
// stored value at request time.
bool valid_sha256_hex(const char *hash)
{
	if(hash == NULL || strlen(hash) != 2 * SHA256_DIGEST_SIZE)
		return false;

	for(unsigned int i = 0; i < 2 * SHA256_DIGEST_SIZE; i++)
		if(!isxdigit((unsigned char)hash[i]) || isupper((unsigned char)hash[i]))
			return false;

	return true;
}

static char * __attribute__((malloc)) double_sha256_password(const char *password)
{
	// Legacy double-SHA256: hex(sha256(hex(sha256(password)))). This is exactly
	// sha256_hex() applied twice, so we reuse it rather than open-coding the
	// nettle digest sequence (and its version guard) a second and third time.
	char *first = sha256_hex(password);
	if(first == NULL)
		return NULL;

	char *second = sha256_hex(first);
	free(first);
	return second;
}

// Thread-safe: getrandom() is a syscall and the /dev/urandom fallback opens
// its own stream per call, so this keeps no state shared between callers
bool get_secure_randomness(uint8_t *buffer, const size_t length)
{
	ssize_t result = -1;
	const char *generator = "getrandom";
	// First try to get randomness in non-blocking mode and print a warning when not enough entropy is available right now
	do {
		result = getrandom(buffer, length, GRND_NONBLOCK);
	} while (result < 0 && errno == EINTR);

	// If not enough entropy is available right now, try again in blocking mode
	if (result < 0 && errno == EAGAIN)
	{
		log_warn("Not enough entropy available right now for generating secure randomness, retrying in blocking mode");
	}
	else
	{
		// If the first try was successful, return the result
		if (result >= 0)
			goto random_success;
	}
	do {
		result = getrandom(buffer, length, 0);
	} while (result < 0 && errno == EINTR);

	if(result < 0)
	{
		log_debug(DEBUG_API, "Getting secure randomness failed (%s), trying /dev/urandom", strerror(errno));
		generator = "/dev/urandom";
		result = getrandom_fallback(buffer, length, 0);
		if(result < 0 || result < (ssize_t)length)
		{
			log_err("Unable to get secure randomness from fallback generator");
			return false;
		}
		else
			log_debug(DEBUG_API, "Fallback to /dev/urandom successful");
	}

	// Check if enough bytes were generated
	if(result != (ssize_t)length)
	{
		log_err("Randomness generator (%s) failed: not enough bytes generated (%zd != %zu)", generator, result, length);
		return false;
	}

random_success:
	log_debug(DEBUG_ANY, "Generated %zd bytes of secure randomness", result);
	return true;
}

static char * __attribute__((malloc)) base64_encode(const uint8_t *data, const size_t length)
{
	// Base64 encoding requires 4 bytes for every 3 bytes of input, plus
	// additional bytes for padding. The output buffer must be large enough
	// to hold the encoded data.
	char *encoded = calloc(BASE64_ENCODE_LENGTH(length) + BASE64_ENCODE_FINAL_LENGTH, sizeof(char));

	// Encode the data
	size_t out_len;
	struct base64_encode_ctx ctx;
	base64_encode_init(&ctx);
	out_len = base64_encode_update(&ctx, encoded, length, data);
	out_len += base64_encode_final(&ctx, encoded + out_len);

	// Length check
	if(out_len > BASE64_ENCODE_LENGTH(length) + BASE64_ENCODE_FINAL_LENGTH)
		log_warn("Base64 encoding may have failed: Output buffer too small? (%zu > %zu)",
		         out_len, BASE64_ENCODE_LENGTH(length) + BASE64_ENCODE_FINAL_LENGTH);

	return encoded;
}

static uint8_t * __attribute__((malloc)) base64_decode(const char *data, size_t *length)
{
	// Base64 decoding requires 3 bytes for every 4 bytes of input, plus
	// additional bytes for padding. The output buffer must be large enough
	// to hold the decoded data.
	const size_t buflen = BASE64_DECODE_LENGTH(strlen(data));
	uint8_t *decoded = calloc(buflen, sizeof(uint8_t));
	if(decoded == NULL)
		return NULL;

	// Decode the data. Since nettle 4.0, the length is passed in as well
	// as out: it carries the size of the destination buffer in and the
	// number of bytes written back out, and decoding fails when the
	// buffer is too small. Earlier versions only write to it, so handing
	// the size in is right for both
	size_t decodedlen = buflen;
	struct base64_decode_ctx ctx;
	base64_decode_init(&ctx);
	if(!base64_decode_update(&ctx, &decodedlen, decoded, strlen(data), data) ||
	   !base64_decode_final(&ctx))
	{
		log_err("Base64 decoding failed");
		free(decoded);
		return NULL;
	}

	*length = decodedlen;
	return decoded;
}

// Balloon hashing is a key derivation function presenting proven memory-hard
// password-hashing and modern design. It was created by Dan Boneh, Henry
// Corrigan-Gibbs (both at Stanford University) and Stuart Schechter (Microsoft
// Research) in 2016. It is a recommended function in NIST password
// guidelines. (see https://pages.nist.gov/800-63-3/sp800-63b.html#memsecretver)
// (introduction taken from https://en.wikipedia.org/wiki/Balloon_hashing)
//
// If phc_string is true, the output will be formatted as a PHC string
// Otherwise, the output will be the raw password hash
static char * __attribute__((malloc)) balloon_password(const char *password,
                                                       const uint8_t salt[SALT_LEN],
                                                       const bool phc_string)
{
	// Parameter check
	if(password == NULL || salt == NULL)
		return strdup("");

	struct timespec start, end;
	// Record starting time
	if(config.debug.api.v.b)
		clock_gettime(CLOCK_MONOTONIC, &start);

	// The space parameter s_cost determines how many blocks of working
	// space the algorithm will require during its computation.  It is
	// common to set s_cost to a high value in order to increase the cost of
	// hardware accelerators built by the adversary.
	// The algorithm will need (s_cost + 1) * digest_size
	//    -> 32KB for s_cost = 1024 and algo = SHA256
	const size_t s_cost = 1024;

	// The time parameter t_cost determines the number of rounds of
	// computation that the algorithm will perform. This can be used to
	// further increase the cost of computation without raising the memory
	// requirement.
	const size_t t_cost = 32;

	// Scratch buffer scratch is a user allocated working space required by
	// the algorithm.  To determine the required size of the scratch buffer
	// use the utility function balloon_itch.  Output of BALLOON algorithm
	// will be written into the output buffer dst that has to be at least
	// digest_size bytes long.
	uint8_t *scratch = calloc(balloon_itch(SHA256_DIGEST_SIZE, s_cost), sizeof(uint8_t));

	// Compute hash of given password password salted with salt and write
	// the result into the output buffer dst
	balloon_sha256(s_cost, t_cost,
	               strlen(password), (const uint8_t *)password,
	               SALT_LEN, salt, scratch, scratch);

	if(config.debug.api.v.b)
	{
		// Record ending time
		clock_gettime(CLOCK_MONOTONIC, &end);

		// Compute elapsed time
		double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1000000000.0;
		log_debug(DEBUG_API, "Balloon hashing took %.1f milliseconds", 1e3*elapsed);
	}

	if(!phc_string)
	{
		// Return raw hash
		return (char*)scratch;
	}

	char *salt_base64 = base64_encode(salt, SALT_LEN);
	char *scratch_base64 = base64_encode(scratch, SHA256_DIGEST_SIZE);

	// Build PHC string-like output (output string is 101 bytes long (measured))
	char *output = calloc(128, sizeof(char));

	if(output == NULL || salt_base64 == NULL || scratch_base64 == NULL)
	{
		log_err("Error while allocating memory for PHC string: %s", strerror(errno));
		goto clean_and_exit;
	}

	// Generate PHC string
	int size = snprintf(output, 128, "$BALLOON-SHA256$v=1$s=%zu,t=%zu$%s$%s",
	                    s_cost,
	                    t_cost,
	                    salt_base64,
	                    scratch_base64);

	if(size < 0)
	{
		// Error
		log_err("Error while generating PHC string: %s", strerror(errno));
		goto clean_and_exit;
	}

clean_and_exit:
	// Clean up
	if(scratch != NULL)
		free(scratch);
	if(salt_base64 != NULL)
		free(salt_base64);
	if(scratch_base64 != NULL)
		free(scratch_base64);

	return output; // may be NULL on failure (unlikely)
}

// Parse a PHC string and return the parameters and hash
// Returns true on success, false on error
static bool parse_PHC_string(const char *phc, size_t *s_cost, size_t *t_cost, uint8_t **salt, uint8_t **hash)
{
	int version = 0;
	char algorithm[64] = { 0 };
	char salt_base64[64] = { 0 };
	char hash_base64[64] = { 0 };

	// Parse PHC string
	int size = sscanf(phc, "$%63[^$]$v=%d$s=%zu,t=%zu$%63[^$]$%63[^$]$",
	                  algorithm,
	                  &version,
	                  s_cost,
	                  t_cost,
	                  salt_base64,
	                  hash_base64);

	// Add null-terminators
	algorithm[sizeof(algorithm) - 1] = '\0';
	salt_base64[sizeof(salt_base64) - 1] = '\0';
	hash_base64[sizeof(hash_base64) - 1] = '\0';

	// Debug output, never the salt or the hash: together they allow guessing
	// the password offline
	log_debug(DEBUG_API, "Parsed PHC string:");
	log_debug(DEBUG_API, "   -> Algorithm: '%s'", algorithm);
	log_debug(DEBUG_API, "   -> Version: %d", version);
	log_debug(DEBUG_API, "   -> s_cost: %zu", *s_cost);
	log_debug(DEBUG_API, "   -> t_cost: %zu", *t_cost);

	// Check parsing result
	if(size != 6)
	{
		// Error
		log_err("Error while parsing PHC string: Found %d instead of 6 elements in definition", size);
		return false;
	}

	// Check PHC string version and algorithm
	if(version != 1)
	{
		// Error
		log_err("Unsupported PHC string version: %d", version);
		return false;
	}

	if(strcmp(algorithm, "BALLOON-SHA256") != 0)
	{
		// Error
		log_err("Unsupported PHC string algorithm: %s", algorithm);
		return false;
	}

	// Decode salt and hash
	size_t salt_len = 0;
	*salt = base64_decode(salt_base64, &salt_len);
	if(*salt == NULL)
	{
		// Error
		log_err("Error while decoding salt");
		return false;
	}
	if(salt_len != SALT_LEN)
	{
		// Error
		log_err("Invalid decoded salt length: %zu, should be %d",
		        salt_len, SALT_LEN);
		free(*salt);
		*salt = NULL;
		return false;
	}

	size_t hash_len = 0;
	*hash = base64_decode(hash_base64, &hash_len);
	if(*hash == NULL)
	{
		// Error
		log_err("Error while decoding hash");
		free(*salt);
		*salt = NULL;
		return false;
	}
	if(hash_len != SHA256_DIGEST_SIZE)
	{
		// Error
		log_err("Invalid decoded hash length: %zu, should be %d",
		        hash_len, SHA256_DIGEST_SIZE);
		free(*salt);
		free(*hash);
		*salt = NULL;
		*hash = NULL;
		return false;
	}

	return true;
}

char * __attribute__((malloc)) create_password(const char *password)
{
	// Generate a 128 bit random salt
	// genrandom() returns cryptographically secure random data
	uint8_t salt[SALT_LEN] = { 0 };
	if(!get_secure_randomness(salt, sizeof(salt)))
		return strdup("");

	// Generate balloon PHC-encoded password hash
	return balloon_password(password, salt, true);
}

// Password attempts within the current second, shared by all webserver worker
// threads, so they are guarded by a mutex to keep the rate limit effective
static pthread_mutex_t rate_limit_lock = PTHREAD_MUTEX_INITIALIZER;
static time_t last_password_attempt = 0;
static unsigned int num_password_attempts = 0;

// Count an expensive password hash against the attempts allowed within the
// current second. Returns false, after a short delay, once they are used up
bool count_password_attempt(void)
{
	pthread_mutex_lock(&rate_limit_lock);
	if(last_password_attempt > 0 &&
	   last_password_attempt == time(NULL))
	{
		if(++num_password_attempts > MAX_PASSWORD_ATTEMPTS_PER_SECOND)
		{
			pthread_mutex_unlock(&rate_limit_lock);
			sleepms(250);
			return false;
		}
	}
	else
	{
		num_password_attempts = 1;
		last_password_attempt = time(NULL);
	}
	pthread_mutex_unlock(&rate_limit_lock);

	return true;
}

// Hand back the attempt a correct password used up, successful logins do not
// count against the rate limit
static void refund_password_attempt(void)
{
	pthread_mutex_lock(&rate_limit_lock);
	if(num_password_attempts > 0)
		num_password_attempts--;
	pthread_mutex_unlock(&rate_limit_lock);
}

// Replace a stored SHA256^2 hash with a BALLOON one. Called from the login path
// only, which holds no lock: this frees the string the cluster thread reads to
// build the credential fingerprint, so it needs the one the API writers take.
// Returns false when the password just verified is no longer the stored one
static bool upgrade_stored_password(const char *password)
{
	char *legacy = double_sha256_password(password);
	if(legacy == NULL)
		return false;

	char *new_hash = create_password(password);

	// lock_shm(), not the sync lock. The string being freed and replaced is a
	// live configuration value, and the thread that walks those to build the
	// credential fingerprint (cluster_config_hash) holds lock_shm while it
	// does - so the sync lock excluded the wrong thread and the use-after-free
	// it was added for was still there. The sync lock is held too, because the
	// two API writers take it around exactly this kind of change; taken in
	// that order because a webserver thread holding lock_shm cannot wait on a
	// lock the cluster thread holds while it waits for lock_shm
	cluster_sync_lock();
	lock_shm();

	// A password set here, taken from a peer or reread from pihole.toml since
	// the login was checked is newer than this one: it stays, and the login
	// is refused
	const bool unchanged = config.webserver.api.pwhash.v.s != NULL &&
	                       strcmp(config.webserver.api.pwhash.v.s, legacy) == 0;
	free(legacy);
	if(!unchanged || new_hash == NULL)
	{
		unlock_shm();
		cluster_sync_unlock();
		free(new_hash);
		return unchanged;
	}

	log_info("Upgrading password from SHA256^2 to BALLOON-SHA256");
	char *upgraded = strdup(new_hash);
	if(config.webserver.api.pwhash.t == CONF_STRING_ALLOCATED)
		free(config.webserver.api.pwhash.v.s);
	config.webserver.api.pwhash.v.s = new_hash;
	config.webserver.api.pwhash.t = CONF_STRING_ALLOCATED;
	unlock_shm();

	// The stored hash really changed, and a cluster decides whose credentials
	// are the newest by the stamp. Without moving it this node publishes a
	// credential fingerprint nothing accounts for, has the upgrade pushed back
	// off it by whichever peer ranks newer, and does it again at the next
	// login - and only where the file took it, since a stamp for a hash that
	// is not on disk is the same difference pointed the other way
	const bool saved = config_write();

	// Writing took in a password set through the CLI meanwhile: the one just
	// verified is no longer valid, and the new one is a change, not a rewrite
	const bool valid = upgraded != NULL && config.webserver.api.pwhash.v.s != NULL &&
	                   strcmp(config.webserver.api.pwhash.v.s, upgraded) == 0;
	free(upgraded);
	cluster_sync_unlock();

	if(saved && valid)
		config_stamp_rewrite();
	else if(saved)
		config_stamp_local_change();

	return valid;
}

enum password_result verify_login(const char *password)
{
	// Check if this is the CLI password
	if(config.webserver.api.cli_pw.v.b && cli_password != NULL)
	{
		// Compare in constant time, the length check keeps memeql_sec()
		// within both strings
		const size_t len = strlen(cli_password);
		if(strlen(password) == len && memeql_sec(cli_password, password, len))
			return CLIPASSWORD_CORRECT;
	}

	// replace_config() frees the hashes under the SHM lock, check copies
	lock_shm();
	char *pwhash = strdup(config.webserver.api.pwhash.v.s);
	char *app_pwhash = strdup(config.webserver.api.app_pwhash.v.s);
	unlock_shm();
	if(pwhash == NULL || app_pwhash == NULL)
	{
		free(pwhash);
		free(app_pwhash);
		return PASSWORD_INCORRECT;
	}

	bool legacy = false;
	enum password_result pw = verify_password(password, pwhash, true, &legacy);
	log_debug(DEBUG_API, "Password %s correct", pw == PASSWORD_CORRECT ? "" : "not");

	// ...and the rewrite here, where no lock is held yet
	if(legacy && !upgrade_stored_password(password))
		pw = PASSWORD_INCORRECT;

	// Check if an application password is set and if it matches. The check
	// above already counted this attempt against the rate limit, so this one
	// does not count it again, and a correct app password hands it back
	if(pw == PASSWORD_INCORRECT &&
	   strlen(app_pwhash) > 0 &&
	   verify_password(password, app_pwhash, false, NULL) == PASSWORD_CORRECT)
	{
		refund_password_attempt();
		log_debug(DEBUG_API, "App password correct");
		pw = APPPASSWORD_CORRECT;
	}

	free(pwhash);
	free(app_pwhash);
	return pw;
}

// Callers must not hold the SHM lock, replace_config() frees the hash under it
bool password_is_set(void)
{
	lock_shm();
	const bool set = config.webserver.api.pwhash.v.s != NULL &&
	                 config.webserver.api.pwhash.v.s[0] != '\0';
	unlock_shm();
	return set;
}

// legacy, where given, says the supplied password matched a stored SHA256^2
// hash and that the caller should rewrite it. Never done here: `PATCH
// /api/config` reaches this through set_and_check_password() while already
// holding cluster_sync_lock(), and taking a non-recursive mutex twice wedges
// the worker with the lock held - which is worse than the race it was for
enum password_result verify_password(const char *password, const char *pwhash,
                                     const bool rate_limiting, bool *legacy)
{
	// No password set
	if(pwhash == NULL || pwhash[0] == '\0')
		return NO_PASSWORD_SET;

	// No password supplied
	if(password == NULL || password[0] == '\0')
		return PASSWORD_INCORRECT;

	// A check without rate limiting leaves the counters alone
	if(rate_limiting && !count_password_attempt())
		return PASSWORD_RATE_LIMITED;

	// Check password hash format
	if(pwhash[0] == '$')
	{
		// Parse PHC string
		size_t s_cost = 0;
		size_t t_cost = 0;
		uint8_t *salt = NULL;
		uint8_t *config_hash = NULL;
		if(!parse_PHC_string(pwhash, &s_cost, &t_cost, &salt, &config_hash))
			return PASSWORD_INCORRECT;
		if(salt == NULL || config_hash == NULL)
			return PASSWORD_INCORRECT;
		char *supplied = balloon_password(password, salt, false);
		const bool result = memcmp(config_hash, supplied, SHA256_DIGEST_SIZE) == 0;

		// Free allocated memory
		free(supplied);
		free(salt);
		free(config_hash);

		// Successful logins do not count against rate-limiting
		if(result && rate_limiting)
			refund_password_attempt();

		return result ? PASSWORD_CORRECT : PASSWORD_INCORRECT;
	}
	else
	{
		// Legacy password
		char *supplied = double_sha256_password(password);
		const bool result = strcmp(pwhash, supplied) == 0;
		free(supplied);

		// The hash is a legacy one, and rewriting it needs the lock the two
		// API writers take - which one of this function's callers is already
		// holding when it gets here. Reported to the caller instead, so the
		// rewrite happens on the login path, which holds nothing
		if(result)
		{
			if(legacy != NULL)
				*legacy = true;

			// Successful logins do not count against rate-limiting
			if(rate_limiting)
				refund_password_attempt();
		}

		return result ? PASSWORD_CORRECT : PASSWORD_INCORRECT;
	}
}

static double sqroot(double square)
{
	double root = square / 3.0;
	if (square <= 0) return 0.0;
	for (unsigned int i=0; i<32; i++)
		root = (root + square / root) / 2;
	return root;
}

static int performance_test_task(const size_t s_cost, const size_t t_cost, const uint8_t password[],
                                 const size_t pwlen, uint8_t salt[SALT_LEN],
                                 double *elapsed1, double *elapsed2)
{
		struct timespec start, end, end2;
		// Scratch buffer scratch is a user allocated working space required by
		// the algorithm.  To determine the required size of the scratch buffer
		// use the utility function balloon_itch.  Output of BALLOON algorithm
		// will be written into the output buffer dst that has to be at least
		// digest_size bytes long.
		const size_t scratch_size = balloon_itch(SHA256_DIGEST_SIZE, s_cost);
		uint8_t *scratch = calloc(scratch_size, sizeof(uint8_t));
		if(scratch == NULL)
		{
			printf("Could not allocate %zu bytes of memory for test!\n", scratch_size);
			return -1;
		}

		// Record starting time
		clock_gettime(CLOCK_MONOTONIC, &start);

		// Compute hash of given password password salted with salt and write
		// the result into the output buffer dst
		balloon_sha256(s_cost, t_cost, pwlen, password, SALT_LEN, salt, scratch, scratch);

		// Record end time
		clock_gettime(CLOCK_MONOTONIC, &end);

		// Compute hash of given password password salted with salt and write
		// the result into the output buffer dst
		balloon_sha256(s_cost, t_cost, pwlen, password, SALT_LEN, salt, scratch, scratch);

		// Record end time
		clock_gettime(CLOCK_MONOTONIC, &end2);

		// Free allocated memory
		free(scratch);

		// Compute elapsed time
		*elapsed1 = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1000000000.0;
		*elapsed2 = (end2.tv_sec - end.tv_sec) + (end2.tv_nsec - end.tv_nsec) / 1000000000.0;
		char prefix[2] = { 0 };
		double formatted = 0.0;
		format_memory_size(prefix, (unsigned long long)scratch_size, &formatted);
		const double avg = (*elapsed1 + *elapsed2)/2;
		const double stdev = sqroot(((*elapsed1 - avg)*(*elapsed1 - avg) + (*elapsed2 - avg)*(*elapsed2 - avg))/2);
		printf("s = %5zu, t = %5zu took %6.1f +/- %4.1f ms (scratch buffer %6.1f%1sB) -> %.0f\n",
		       s_cost, t_cost, 1e3*avg, 1e3*stdev, formatted, prefix, 1.0*(s_cost*t_cost)/avg);

		// Break if test took longer than half a second
		if(avg > 0.5)
			return 1;
		return 0;
}

// Run performance tests until individual test result gets beyond 3 seconds
int run_performance_test(void)
{
	struct timespec start, end;
	// Record starting time
	clock_gettime(CLOCK_MONOTONIC, &start);

	// Test password
	const uint8_t password[] = "abcdefghijklmnopqrstuvwxyz0123456789!\"§$%&/()=?";

	// Generate a 128 bit random salt
	// genrandom() returns cryptographically secure random data
	uint8_t salt[SALT_LEN] = { 0 };
	if(!get_secure_randomness(salt, sizeof(salt)))
		return EXIT_FAILURE;

	printf("Running time-performance test:\n");
	size_t t_t_cost = 16;
	const size_t t_s_cost = 512;
	cJSON *time_test = cJSON_CreateArray();
	unsigned int i = 0;
	while(true)
	{
		double elapsed1 = 0.0, elapsed2 = 0.0;
		const int ret = performance_test_task(t_s_cost, t_t_cost, password, sizeof(password), salt,
		                                      &elapsed1, &elapsed2);

		if(ret == -1)
			return EXIT_FAILURE;

		if(i > 0)
		{
			// We do not want to include the first test in the
			// average as the first call is slower
			cJSON_AddItemToArray(time_test, cJSON_CreateNumber(1.0*(t_s_cost*t_t_cost)/elapsed1));
			cJSON_AddItemToArray(time_test, cJSON_CreateNumber(1.0*(t_s_cost*t_t_cost)/elapsed2));
		}

		if(ret == 1)
			break;

		// Double time costs
		t_t_cost *= 2;
		i++;
	}

	printf("\nRunning space-performance test:\n");
	const size_t s_t_cost = 512;
	size_t s_s_cost = 8;
	cJSON *space_test = cJSON_CreateArray();
	while(true)
	{
		double elapsed1 = 0.0, elapsed2 = 0.0;
		const int ret = performance_test_task(s_s_cost, s_t_cost, password, sizeof(password), salt,
		                                      &elapsed1, &elapsed2);

		cJSON_AddItemToArray(space_test, cJSON_CreateNumber(1.0*(s_t_cost*s_s_cost)/elapsed1));
		cJSON_AddItemToArray(space_test, cJSON_CreateNumber(1.0*(s_t_cost*s_s_cost)/elapsed2));

		if(ret == -1)
			return EXIT_FAILURE;
		else if(ret == 1)
			break;

		// Double space costs
		s_s_cost *= 2;
	}

	clock_gettime(CLOCK_MONOTONIC, &end);
	const double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) / 1000000000.0;

	// Compute average time and space costs from data in cJSON arrays
	cJSON *item = NULL;
	double t_avg_sum1 = 0.0;
	cJSON_ArrayForEach(item, time_test)
	{
		t_avg_sum1 += item->valuedouble;
	}
	t_avg_sum1 /= cJSON_GetArraySize(time_test);

	double s_avg_sum1 = 0.0;
	cJSON_ArrayForEach(item, space_test)
	{
		s_avg_sum1 += item->valuedouble;
	}
	s_avg_sum1 /= cJSON_GetArraySize(space_test);

	// Get standard deviations
	double t_stdev_sum1 = 0.0;
	cJSON_ArrayForEach(item, time_test)
	{
		t_stdev_sum1 += (item->valuedouble - t_avg_sum1)*(item->valuedouble - t_avg_sum1);
	}
	t_stdev_sum1 = sqroot(t_stdev_sum1/cJSON_GetArraySize(time_test));

	double s_stdev_sum1 = 0.0;
	cJSON_ArrayForEach(item, space_test)
	{
		s_stdev_sum1 += (item->valuedouble - s_avg_sum1)*(item->valuedouble - s_avg_sum1);
	}
	s_stdev_sum1 = sqroot(s_stdev_sum1/cJSON_GetArraySize(space_test));

	// Free allocated memory
	cJSON_Delete(time_test);
	cJSON_Delete(space_test);

	// Print results
	printf("\nAverage time-performance index:  %9.0f +/- %.0f (s = %zu)\n", t_avg_sum1, t_stdev_sum1, t_s_cost);
	printf("Average space-performance index: %9.0f +/- %.0f (t = %zu)\n", s_avg_sum1, s_stdev_sum1, s_t_cost);
	printf("\nTotal test time: %.1f seconds\n\n", elapsed);

	return EXIT_SUCCESS;
}

static bool password_matches(const char *password, const char *pwhash)
{
	return (strlen(password) == 0 && strlen(pwhash) == 0) ||
	       verify_password(password, pwhash, false, NULL) == PASSWORD_CORRECT;
}

bool set_and_check_password(struct conf_item *conf_item, const char *password)
{
	// Check if the user wants to set an empty password but the password is
	// already empty, or if the newly set password is the same as the old
	// one. The hash precedes the password in the config being built
	if(password_matches(password, (conf_item - 1)->v.s))
	{
		log_debug(DEBUG_CONFIG, "Password unchanged, not updating");
		return true;
	}

	// Get password hash as allocated string (an empty string is hashed to an
	// empty string). The running hash stays valid, and with it all sessions,
	// if it is for the same password
	const char *running = config.webserver.api.pwhash.v.s;
	const bool keep = strcmp(running, (conf_item - 1)->v.s) != 0 && password_matches(password, running);
	char *pwhash = keep ? strdup(running) :
	               strlen(password) > 0 ? create_password(password) : strdup("");

	// Verify that the password hash is valid or that no password is set
	const enum password_result status = verify_password(password, pwhash, false, NULL);
	if(status != PASSWORD_CORRECT && status != NO_PASSWORD_SET)
	{
		free(pwhash);
		log_warn("Failed to create password hash (verification failed), password remains unchanged");
		return false;
	}

	// Get pointer to pwhash instead
	conf_item--;

	// Free previously allocated memory (if applicable)
	if(conf_item->t == CONF_STRING_ALLOCATED)
		free(conf_item->v.s);

	// Set item
	conf_item->v.s = pwhash;
	conf_item->t = CONF_STRING_ALLOCATED;
	log_debug(DEBUG_CONFIG, "Set %s to (hidden)", conf_item->k);

	return true;
}

bool generate_password(char **password, char **pwhash)
{
	// Generate a 256 bit random password
	// genrandom() returns cryptographically secure random data
	uint8_t password_raw[APPPW_LEN] = { 0 };
	if(!get_secure_randomness(password_raw, sizeof(password_raw)))
		return false;

	// Encode password as base64
	*password = base64_encode(password_raw, sizeof(password_raw));

	if(*password == NULL)
	{
		log_err("Error while encoding password as base64");
		return false;
	}

	if(pwhash == NULL)
	{
		// No password hash requested
		return true;
	}

	// Generate a 128 bit random salt
	uint8_t salt[SALT_LEN] = { 0 };
	if(!get_secure_randomness(salt, sizeof(salt)))
		return false;

	// Generate balloon PHC-encoded password hash
	*pwhash = balloon_password(*password, salt, true);

	// Verify that the password hash is valid
	if(verify_password(*password, *pwhash, false, NULL) != PASSWORD_CORRECT)
	{
		free(*password);
		*password = NULL;
		free(*pwhash);
		*pwhash = NULL;
		log_warn("Failed to create password hash (verification failed), app password not available");
		return false;
	}

	return true;
}

// Read the cluster secret, creating it if this node does not have one yet. All
// nodes of a cluster share the same secret, so the file is copied to the other
// nodes once - there is nothing per-peer to manage
// Replace the secret with one handed over by a node we are joining. The file is
// rewritten rather than merged: a node belongs to one cluster
bool adopt_cluster_secret(const char *secret)
{
	if(secret == NULL || strlen(secret) < CLUSTER_SECRET_MINLEN)
		return false;

	// Written and renamed, so a node reading it while we write never sees
	// half a secret and the mode is right before it is in place
	char tmpfile[sizeof(CLUSTER_SECRET_FILE) + 32] = "";
	snprintf(tmpfile, sizeof(tmpfile), "%s.%u.tmp", CLUSTER_SECRET_FILE, (unsigned int)getpid());
	unlink(tmpfile);

	const int fd = open(tmpfile, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
	                    S_IRUSR | S_IWUSR);
	if(fd < 0)
	{
		log_err("Failed to create %s: %s", tmpfile, strerror(errno));
		return false;
	}

	FILE *file = fdopen(fd, "w");
	if(file == NULL)
	{
		log_err("Failed to open %s for writing: %s", tmpfile, strerror(errno));
		close(fd);
		unlink(tmpfile);
		return false;
	}

	const bool written = fputs(secret, file) != EOF;
	const bool flushed = fflush(file) == 0 && fsync(fileno(file)) == 0;
	if(fclose(file) != 0 || !written || !flushed)
	{
		log_err("Failed to write the cluster secret: %s", strerror(errno));
		unlink(tmpfile);
		return false;
	}

	if(rename(tmpfile, CLUSTER_SECRET_FILE) != 0)
	{
		log_err("Failed to install %s: %s", CLUSTER_SECRET_FILE, strerror(errno));
		unlink(tmpfile);
		return false;
	}

	log_info("Adopted the cluster secret of the node this one is joining");

	return publish_cluster_secret(strdup(secret));
}

bool create_cluster_secret(void)
{
	publish_cluster_secret(NULL);

	// An existing secret is used as it is
	FILE *file = fopen(CLUSTER_SECRET_FILE, "r");
	if(file != NULL)
	{
		char buffer[256] = { 0 };
		const bool okay = fgets(buffer, sizeof(buffer), file) != NULL;
		fclose(file);

		// Trailing newlines are what an editor adds, not part of the secret
		size_t len = strlen(buffer);
		while(len > 0 && (buffer[len - 1] == '\n' || buffer[len - 1] == '\r'))
			buffer[--len] = '\0';

		// Long enough to be worth deriving a key from. A shorter one would
		// be taken at startup and then refused on every single request,
		// with nothing saying why
		if(okay && len >= CLUSTER_SECRET_MINLEN)
			return publish_cluster_secret(strdup(buffer));

		if(okay && len > 0)
			log_warn("Cluster secret in %s is shorter than %d characters, replacing it",
			         CLUSTER_SECRET_FILE, CLUSTER_SECRET_MINLEN);

		// An empty or unreadable file would make the O_EXCL below fail
		// forever, so it goes and a fresh secret takes its place
		log_warn("Cluster secret file %s is unusable, replacing it", CLUSTER_SECRET_FILE);
		if(unlink(CLUSTER_SECRET_FILE) < 0 && errno != ENOENT)
		{
			log_err("Failed to remove %s: %s", CLUSTER_SECRET_FILE, strerror(errno));
			return false;
		}
	}

	char *generated = NULL;
	if(!generate_password(&generated, NULL))
	{
		log_err("Failed to generate a cluster secret");
		return false;
	}

	// Created with its final permissions right away: FTL runs with umask(0),
	// so a file opened by name would be world-readable until a later chmod,
	// which is a window a local user can grab the secret in. O_EXCL because
	// we only get here when the file does not exist
	const int fd = open(CLUSTER_SECRET_FILE, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
	                    S_IRUSR | S_IWUSR);
	if(fd < 0)
	{
		log_err("Failed to create %s: %s", CLUSTER_SECRET_FILE, strerror(errno));
		free(generated);
		return false;
	}

	file = fdopen(fd, "w");
	if(file == NULL)
	{
		log_err("Failed to open %s for writing: %s", CLUSTER_SECRET_FILE, strerror(errno));
		close(fd);
		free(generated);
		return false;
	}

	// Both matter: a full disk shows up in either the write or the flush
	const bool written = fputs(generated, file) != EOF;
	if(fclose(file) != 0 || !written)
	{
		log_err("Failed to write the cluster secret: %s", strerror(errno));
		unlink(CLUSTER_SECRET_FILE);
		free(generated);
		return false;
	}

	log_info("Generated a cluster secret in %s - copy this file to the other nodes",
	         CLUSTER_SECRET_FILE);

	return publish_cluster_secret(generated);
}

bool cluster_secret_copy(char *buf, const size_t buflen)
{
	pthread_mutex_lock(&cluster_pw_lock);
	const size_t len = cluster_pw != NULL ? strlen(cluster_pw) : 0;
	const bool usable = len >= CLUSTER_SECRET_MINLEN && len < buflen;
	if(usable)
		memcpy(buf, cluster_pw, len + 1);
	pthread_mutex_unlock(&cluster_pw_lock);

	return usable;
}

bool create_cli_password(void)
{
	// Check if the CLI password is enabled
	if(!config.webserver.api.cli_pw.v.b)
	{
		log_debug(DEBUG_API, "CLI password is not set");
		return true;
	}

	// Generate a new CLI password hash
	if(!generate_password(&cli_password, NULL))
	{
		log_err("Failed to generate CLI password hash!");
		return false;
	}

	// Create a new file rather than truncating an existing one, whose mode may
	// be wider and which another process may already hold open. O_EXCL after
	// unlink() means we create it ourselves, O_NOFOLLOW refuses a planted symlink
	if(unlink(CLI_PW_FILE) != 0 && errno != ENOENT)
		log_warn("Failed to remove old CLI password file: %s", strerror(errno));
	const mode_t mode = S_IRUSR | S_IWUSR | S_IRGRP;
	const int fd = open(CLI_PW_FILE, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
	if(fd < 0)
	{
		log_err("Failed to open CLI password file for writing: %s", strerror(errno));
		free(cli_password);
		cli_password = NULL;
		return false;
	}

	// Pin the mode on the handle, the umask may have trimmed it
	if(fchmod(fd, mode) != 0)
		log_warn("Unable to set permissions on CLI password file: %s", strerror(errno));

	// Write password
	const size_t len = strlen(cli_password);
	size_t done = 0;
	while(done < len)
	{
		const ssize_t ret = write(fd, cli_password + done, len - done);
		if(ret < 0 && errno == EINTR)
			continue;
		if(ret <= 0)
		{
			if(ret == 0)
				errno = EIO;
			break;
		}
		done += (size_t)ret;
	}
	if(done < len)
	{
		log_err("Failed to write CLI password to file: %s", strerror(errno));
		close(fd);
		unlink(CLI_PW_FILE);
		free(cli_password);
		cli_password = NULL;
		return false;
	}

	close(fd);

	log_debug(DEBUG_API, "CLI password set and stored in file");
	return true;
}

bool remove_cli_password(void)
{
	// Remove the CLI password from memory (if allocated)
	if(cli_password != NULL)
	{
		free(cli_password);
		cli_password = NULL;
	}

	// Empty the CLI password file before removing it, for anyone still holding
	// it open. Without O_CREAT, a missing file is not created, O_NOFOLLOW leaves
	// the target of a symlink alone (the symlink is still removed below) and
	// O_NONBLOCK keeps a FIFO from blocking us
	const int fd = open(CLI_PW_FILE, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if(fd >= 0)
		close(fd);
	else if(errno == ENOENT)
		return true;
	else
		log_warn("Failed to empty CLI password file: %s", strerror(errno));

	// Remove the CLI password file from disk
	if(unlink(CLI_PW_FILE) < 0)
	{
		log_err("Failed to remove CLI password file: %s", strerror(errno));
		return false;
	}

	log_debug(DEBUG_API, "CLI password removed");
	return true;
}
