/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation 2FA methods
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "api/api.h"
#include "webserver/json_macros.h"
#include "log.h"
#include "config/config.h"
// generate_password(), count_password_attempt()
#include "config/password.h"
// save_config()
#include "config/toml_writer.h"
// lock_shm(), unlock_shm()
#include "shmem.h"

// TOTP+HMAC
#include <nettle/hmac.h>
#include <nettle/sha1.h>
// pthread_mutex_t
#include <pthread.h>
// nettle version
#include <nettle/version.h>

static uint32_t hotp(const uint8_t *key, size_t key_len, const uint64_t counter, const uint8_t digits)
{
	// Initialize HMAC-SHA1 (RFC 2104)
	// TOTP uses HMAC-SHA1 (RFC 6238, section 5.1)
	struct hmac_sha1_ctx ctx;
	hmac_sha1_set_key(&ctx, key_len, key);

	// Convert counter to big endian
	const uint64_t counter_be = htobe64(counter);

	// Compute HMAC-SHA1
	hmac_sha1_update(&ctx, sizeof(counter_be), (uint8_t*)&counter_be);
	uint8_t out[SHA1_DIGEST_SIZE];
#if NETTLE_VERSION_MAJOR >= 4
	hmac_sha1_digest(&ctx, out);
#else
	hmac_sha1_digest(&ctx, SHA1_DIGEST_SIZE, out);
#endif
	// Truncate HMAC-SHA1 for ease of use
	// RFC 6238 (section 5.3): offset = last nibble of hash
	const uint8_t offset = out[SHA1_DIGEST_SIZE-1] & 0x0F;
	// RFC 6238 (section 5.3): binary = (hash[offset] & 0x7F)   << 24 |
	//                                  (hash[offset+1] & 0xFF) << 16 |
	//                                  (hash[offset+2] & 0xFF) << 8 |
	//                                  (hash[offset+3] & 0xFF)
	const uint32_t binary = (out[offset] & 0x7F) << 24 |
	                        (out[offset+1] & 0xFF) << 16 |
	                        (out[offset+2] & 0xFF) << 8 |
	                        (out[offset+3] & 0xFF);
	// RFC 6238 (section 5.3): HOTP = binary mod 10^digits
	uint32_t mask = 10;
	for(unsigned int i = 1; i < digits; i++)
		mask *= 10;
	return binary % mask;
}

// RFC 6238 (section 4.1): T0 is the Unix time to start counting time steps
// (default value is 0, i.e., the Unix epoch) and is also a system parameter.
#define RFC6238_T0 0
// RFC 6238 (section 5.2): We RECOMMEND a default time-step size of 30 seconds.
// This default value of 30 seconds is selected as a balance between security
// and usability.
#define RFC6238_X 30
// RFC 6238 (section 4, R6): The algorithm MUST use a strong shared secret. The
// length of the shared secret MUST be at least 128 bits (16 Byte). This
// document RECOMMENDs a shared secret length of 160 bits (20 Byte).
#define RFC6238_SECRET_LEN 160/8
// The number of digits to truncate to is not specified in RFC 6238. RFC 4226
// (section 5.3) specifies that the default is 6 (up to 8) digits, however, the
// example given in RFC 6238 uses 8 digits.
#define RFC6238_DIGITS 6

#define RFC6238_SECRET_B32_LEN (RFC6238_SECRET_LEN*8/5)

static uint32_t totp(const uint8_t *key, const size_t key_len, const time_t now)
{
	// Get time
	// RFC 6238 (section 4.2): T = (Current Unix time - T0) / X
	// T is an integer and represents the number of time steps between the
	// initial time T0 and the current time. T needs to be big endian
	const uint64_t T = (now - RFC6238_T0) / RFC6238_X;

	// RFC 6238 (section 4.2): TOTP(K, T) = HOTP(K,C) with C = T
	return hotp(key, key_len, T, RFC6238_DIGITS);
}

static bool decode_base32_to_uint8_array(const char *base32, uint8_t *out, const size_t out_len)
{
	// Base32 alphabet
	const char *b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

	// Check input for validity
	if(out_len == 0 || out_len*8/5 < strlen(base32) || out_len*8%5 != 0)
	{
		log_err("Decoding base32 2FA secret failed, invalid length (%zu)", out_len);
		return false;
	}

	// Initialize output array
	memset(out, 0, out_len);

	// Iterate over input string
	size_t out_pos = 0u;
	for(size_t i = 0; i < strlen(base32); i++)
	{
		// Get current character
		const char c = base32[i];

		// Get position of current character in base32 alphabet
		const char *c_pos = strchr(b32, toupper(c));
		if(c_pos == NULL)
		{
			log_err("Decoding base32 2FA secret failed, invalid character '%c'", c);
			return false;
		}

		// Get value of current character
		const uint8_t c_val = (uint8_t)(c_pos-b32);

		// Iterate over 5 bits of the current character
		for(unsigned int j = 0; j < 5; j++)
		{
			// Current bit position
			const unsigned int bit = 4-j;

			// Get current bit in the current character
			const uint8_t c_bit = (c_val >> bit) & 1;

			// Get current byte position in the output array
			out_pos = (i*5+j)/8;

			// If we are out of bounds, return false
			if(out_pos >= out_len)
			{
				log_err("Decoding base32 2FA secret failed, out of bounds (%zu >= %zu)", out_pos, out_len);
				return false;
			}

			// Set current bit in the output array
			out[out_pos] |= c_bit << (7-((i*5+j)%8));
		}
	}

	return true;
}

static bool encode_uint8_t_array_to_base32(const uint8_t *in, const size_t in_len, char *base32, size_t base32_len)
{
	// Base32 alphabet
	const char *b32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

	// Check input for validity
	if(in_len == 0 || in_len > base32_len*5/8 || in_len%5 != 0)
	{
		log_err("Encoding base32 2FA secret failed, invalid input length");
		return false;
	}

	// Initialize base32 output array
	memset(base32, 0, base32_len);

	// Iterate over input string
	size_t base32_pos = 0u;
	for(size_t i = 0; i < in_len; i++)
	{
		// Get current byte
		const uint8_t b = in[i];

		// Iterate over 8 bits of the current byte
		for(unsigned int j = 0; j < 8; j++)
		{
			// Current bit position
			const unsigned int bit = 7-j;

			// Get current bit in the current byte
			const uint8_t b_bit = (b >> bit) & 1;

			// Get current byte position in the base32 output array
			base32_pos = (i*8+j)/5;

			// If we are out of bounds, return false
			if(base32_pos >= base32_len)
			{
				log_err("Decoding base32 2FA secret failed, base32 output array is too small");
				return false;
			}

			// Set current bit in the base32 output array
			base32[base32_pos] |= b_bit << (4-((i*8+j)%5));
		}
	}

	// Iterate over base32 output array and replace each byte with its
	// corresponding character in the base32 alphabet
	for(size_t i = 0; i <= base32_pos; i++)
		base32[i] = b32[(uint8_t)base32[i]];

	return true;
}

// Whether a second factor is configured. replace_config() frees the secret
// under the SHM lock
bool totp_is_set(void)
{
	lock_shm();
	const char *secret = config.webserver.api.totp_secret.v.s;
	const bool set = secret != NULL && secret[0] != '\0';
	unlock_shm();
	return set;
}

// Copy the TOTP secret from the config to the provided buffer, ensuring thread
// safety and validating the secret length. Returns true on success, false on
// failure.
static bool copy_totp_secret(char *secret, const size_t secret_len)
{
	if(secret == NULL || secret_len == 0)
		return false;

	secret[0] = '\0';

	lock_shm();
	const char *cfg_secret = config.webserver.api.totp_secret.v.s;
	if(cfg_secret == NULL)
	{
		unlock_shm();
		return true;
	}

	const size_t len = strnlen(cfg_secret, secret_len);
	if(len >= secret_len)
	{
		unlock_shm();
		log_err("2FA secret exceeds maximum supported length (%zu)", secret_len - 1);
		return false;
	}

	memcpy(secret, cfg_secret, len);
	secret[len] = '\0';
	unlock_shm();

	return true;
}

static time_t last_attempt = 0;
// Last accepted time-step counter (RFC 6238 T value). Tracking the counter
// instead of the raw code value enforces true one-time-use: once a step has
// been accepted, that step and any earlier one can never be replayed, even
// though the code stays numerically valid across the -1..+1 acceptance window.
static uint64_t last_counter = 0;
// ...and the last one a login on this node accepted, which the cluster tells
// its peers about at once
static uint64_t local_counter = 0;
// Invalid codes in a row lock 2FA logins for a while, a valid code resets the
// count. All webserver threads share this state, guarded by totp_lock
#define TOTP_MAX_FAILURES 10
#define TOTP_LOCKOUT_TIME 300
static unsigned int failed_codes = 0;
static time_t locked_until = 0;
static pthread_mutex_t totp_lock = PTHREAD_MUTEX_INITIALIZER;
enum totp_status verifyTOTP(const uint32_t incode, const char *remote_addr)
{
	pthread_mutex_lock(&totp_lock);

	// Refuse even a valid code while 2FA logins are locked
	const time_t now = time(NULL);
	if(now < locked_until)
	{
		pthread_mutex_unlock(&totp_lock);
		return TOTP_LOCKED;
	}

	// Only one attempt per second is allowed
	if(now == last_attempt)
	{
		pthread_mutex_unlock(&totp_lock);
		return TOTP_RATE_LIMIT;
	}
	last_attempt = now;

	char b32_secret[RFC6238_SECRET_B32_LEN + 1] = { 0 };
	if(!copy_totp_secret(b32_secret, sizeof(b32_secret)) || b32_secret[0] == '\0')
	{
		pthread_mutex_unlock(&totp_lock);
		return TOTP_INVALID;
	}

	// Decode base32 secret
	uint8_t decoded_secret[RFC6238_SECRET_LEN];
	if(!decode_base32_to_uint8_array(b32_secret, decoded_secret, sizeof(decoded_secret)))
	{
		pthread_mutex_unlock(&totp_lock);
		return TOTP_INVALID;
	}

	// Verify code for the previous, the current and the next time step
	// Defer a reuse verdict until the whole window has been checked: two
	// adjacent time steps can yield identical digits, so a match on a stale
	// step must not prevent a genuinely fresh (later) step from being
	// accepted for the same submitted code.
	bool reused = false;
	for(int i = -1; i <= 1; i++)
	{
		const time_t t = now + i*RFC6238_X;
		// Time-step counter for this candidate window (RFC 6238 T value),
		// matching the value used internally by totp()
		const uint64_t counter = (t - RFC6238_T0) / RFC6238_X;
		const uint32_t gencode = totp(decoded_secret, sizeof(decoded_secret), t);

		// Verify code
		// RFC 6238 (section 4.2): If the calculated value matches the value
		// provided by the user, then the user is authenticated
		// RFC 6238 (section 4.3): The server MUST NOT accept a TOTP value
		// generated more than 30 seconds in the future
		// RFC 6238 (section 4.3): The server MUST NOT accept a TOTP value
		// generated more than 30 seconds in the past
		// RFC 6238 (section 4.3): The server MUST NOT accept a TOTP value
		// it accepted previously
		if(gencode == incode)
		{
			// Reject reuse of an already accepted (or earlier) time
			// step, but keep scanning in case a later, still-fresh
			// step also matches this code
			if(counter <= last_counter)
			{
				reused = true;
				continue;
			}
			const char *which = i == -1 ? "previous" : i == 0 ? "current" : "next";
			log_web_debug(DEBUG_API, "2FA code from %s time step is valid", which);
			last_counter = counter;
			local_counter = counter;
			failed_codes = 0;
			pthread_mutex_unlock(&totp_lock);
			return TOTP_CORRECT;
		}
	}

	if(reused)
	{
		log_web(LOG_WARNING, "2FA code has already been used, please wait %lu seconds",
		         (unsigned long)(RFC6238_X - (now % RFC6238_X)));
		pthread_mutex_unlock(&totp_lock);
		return TOTP_REUSED;
	}

	if(++failed_codes < TOTP_MAX_FAILURES)
		log_warn("Invalid 2FA code from %s (%u of %d failed attempts)",
		         remote_addr, failed_codes, TOTP_MAX_FAILURES);
	else
	{
		log_warn("Invalid 2FA code from %s, locking 2FA logins for %d seconds after %d failed attempts",
		         remote_addr, TOTP_LOCKOUT_TIME, TOTP_MAX_FAILURES);
		failed_codes = 0;
		locked_until = now + TOTP_LOCKOUT_TIME;
	}

	pthread_mutex_unlock(&totp_lock);
	return TOTP_INVALID;
}

// The last accepted time step, for the cluster to publish so a code used on one
// node is known to be spent on the others
uint64_t totp_last_counter(void)
{
	pthread_mutex_lock(&totp_lock);
	const uint64_t counter = last_counter;
	pthread_mutex_unlock(&totp_lock);
	return counter;
}

uint64_t totp_local_counter(void)
{
	pthread_mutex_lock(&totp_lock);
	const uint64_t counter = local_counter;
	pthread_mutex_unlock(&totp_lock);
	return counter;
}

// A time step a peer has already accepted. Raising this node's guard to it
// makes that step, and any earlier one, unusable here too - the same code
// cannot be replayed from node to node while it is still numerically valid
void totp_observe_counter(const uint64_t counter)
{
	// A peer accepts at most the next step, and its clock may run a little
	// ahead of ours. A step beyond that was never accepted anywhere, and it
	// would spend every code here up to it
	const uint64_t limit = (uint64_t)(time(NULL) - RFC6238_T0) / RFC6238_X + 2;
	if(counter > limit)
		return;

	pthread_mutex_lock(&totp_lock);
	if(counter > last_counter)
		last_counter = counter;
	pthread_mutex_unlock(&totp_lock);
}

// Print TOTP code to stdout (for CLI use)
int printTOTP(void)
{
	char b32_secret[RFC6238_SECRET_B32_LEN + 1] = { 0 };
	if(!copy_totp_secret(b32_secret, sizeof(b32_secret)))
		return EXIT_FAILURE;

	if(strlen(b32_secret) == 0)
	{
		puts("0");
		return EXIT_SUCCESS;
	}
	// Decode base32 secret
	uint8_t decoded_secret[RFC6238_SECRET_LEN];
	if(!decode_base32_to_uint8_array(b32_secret, decoded_secret, sizeof(decoded_secret)))
		return EXIT_FAILURE;

	// Get current time
	const time_t now = time(NULL);
	const uint32_t code = totp(decoded_secret, sizeof(decoded_secret), now);

	printf("%u\n", code);

	return EXIT_SUCCESS;
}


// A QR code may be generated from the data using
// otpauth://totp/<label>?secret=<secret>&issuer=<issuer>&algorithm=<algorithm>&digits=<digits>&period=<period>
int generateTOTP(struct ftl_conn *api)
{
	// Generate random secret using the system's random number generator
	uint8_t random_secret[RFC6238_SECRET_LEN];
	if(!get_secure_randomness(random_secret, sizeof(random_secret)))
		return send_json_error(api, 500, "internal_error", "Failed to generate random secret", strerror(errno));

	// Encode base32 secret
	const size_t base32_len = sizeof(random_secret)*8/5+1;
	char *base32 = calloc(base32_len, sizeof(char));
	if(base32 == NULL)
		return send_json_error(api, 500, "internal_error", "Failed to allocate memory for the TOTP secret", strerror(errno));

	if(!encode_uint8_t_array_to_base32(random_secret, sizeof(random_secret), base32, base32_len))
	{
		free(base32);
		return send_json_error(api, 500, "internal_error", "Failed to encode secret", "Check FTL.log for details");
	}

	// Create JSON object
	cJSON *tjson = cJSON_CreateObject();
	JSON_REF_STR_IN_OBJECT(tjson, "type", "totp");
	char *account = copy_config_string(&config.webserver.domain);
	cJSON_AddStringToObject(tjson, "account", account != NULL ? account : "");
	free(account);
	JSON_REF_STR_IN_OBJECT(tjson, "issuer", "Pi-hole%20API");
	JSON_REF_STR_IN_OBJECT(tjson, "algorithm", "SHA1");
	JSON_ADD_NUMBER_TO_OBJECT(tjson, "digits", RFC6238_DIGITS);
	JSON_ADD_NUMBER_TO_OBJECT(tjson, "period", RFC6238_X);
	JSON_ADD_NUMBER_TO_OBJECT(tjson, "offset", RFC6238_T0);
	JSON_COPY_STR_TO_OBJECT(tjson, "secret", base32);
	free(base32);
	base32 = NULL;

	// Generate a few codes to show the user how to use the secret
	cJSON *codes = cJSON_CreateArray();
	for(int i = 0; i < 5; i++)
	{
		const time_t now = time(NULL) + (i-1)*RFC6238_X;
		const uint32_t code = totp(random_secret, sizeof(random_secret), now);
		JSON_ADD_NUMBER_TO_ARRAY(codes, code);
	}
	JSON_ADD_ITEM_TO_OBJECT(tjson, "codes", codes);

	// Send JSON response
	cJSON *json = cJSON_CreateObject();
	JSON_ADD_ITEM_TO_OBJECT(json, "totp", tjson);
	JSON_SEND_OBJECT(json);
}

int generateAppPw(struct ftl_conn *api)
{
	// An app session that may not change the settings could not use it
	if(api->session.used && api->session.app && !config.webserver.api.app_sudo.v.b)
	{
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Unable to create an app password",
		                       "App sessions without webserver.api.app_sudo cannot create app passwords");
	}

	// Generating takes two expensive hashes, so it counts against the
	// limit of login attempts per second
	if(!count_password_attempt())
	{
		return send_json_error(api, 429,
		                       "rate_limiting",
		                       "Rate-limiting app password requests",
		                       NULL);
	}

	// Generate and set app password
	char *password = NULL, *pwhash = NULL;
	if(!generate_password(&password, &pwhash))
	{
		return send_json_error(api,
		                       500,
		                       "internal_error",
		                       "Failed to generate app password",
		                       "Check FTL.log for details");
	}

	// Create JSON object
	cJSON *tjson = cJSON_CreateObject();
	JSON_COPY_STR_TO_OBJECT(tjson, "password", password);
	JSON_COPY_STR_TO_OBJECT(tjson, "hash", pwhash);
	free(password);
	password = NULL;
	free(pwhash);
	pwhash = NULL;

	// Send JSON response
	cJSON *json = cJSON_CreateObject();
	JSON_ADD_ITEM_TO_OBJECT(json, "app", tjson);
	JSON_SEND_OBJECT(json);
}

int generatePrometheusToken(struct ftl_conn *api)
{
	// A new token is a config change, so the restrictions of the config
	// PATCH endpoint apply
	if(api->session.used && api->session.app && !config.webserver.api.app_sudo.v.b)
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Unable to change configuration (read-only)",
		                       "The current app session is not allowed to modify Pi-hole config settings (webserver.api.app_sudo is false)");

	if(api->session.used && api->session.cli)
		return send_json_error(api, 403,
		                       "forbidden",
		                       "Unable to change configuration (read-only)",
		                       "The current CLI session is not allowed to modify Pi-hole config settings");

	if(config.misc.readOnly.v.b)
		return send_json_error(api, 403,
		                       "forbidden",
		                       "The config is currently in read-only mode",
		                       NULL);

	// An environment variable always wins over the stored hash, so a token
	// generated here could never authenticate. Refuse like the config PATCH
	// endpoint does.
	if(config.webserver.api.prometheus.token.f & FLAG_ENV_VAR)
		return send_json_error(api,
		                       400,
		                       "bad_request",
		                       "Config items set via environment variables cannot be changed via the API",
		                       config.webserver.api.prometheus.token.k);

	// Generate a random 256 bit token for the Prometheus endpoint. We reuse
	// generate_password() (without requesting the slow balloon hash) purely
	// to obtain a base64-encoded, cryptographically secure random string.
	char *token = NULL;
	if(!generate_password(&token, NULL))
	{
		return send_json_error(api,
		                       500,
		                       "internal_error",
		                       "Failed to generate Prometheus token",
		                       "Check FTL.log for details");
	}

	// Compute the SHA-256 hash that is stored in
	// webserver.api.prometheus.token. The raw token itself is never stored by
	// FTL - it is returned to the caller here exactly once.
	char *hash = sha256_hex(token);
	if(hash == NULL)
	{
		free(token);
		return send_json_error(api,
		                       500,
		                       "internal_error",
		                       "Failed to hash Prometheus token",
		                       "Check FTL.log for details");
	}

	// Create JSON object with the raw token (shown exactly once) and its hash
	cJSON *tjson = cJSON_CreateObject();
	JSON_COPY_STR_TO_OBJECT(tjson, "token", token);
	JSON_COPY_STR_TO_OBJECT(tjson, "hash", hash);
	free(token);
	token = NULL;

	// Store the hash in the configuration immediately, replacing (and thereby
	// invalidating) any previously configured token. Ownership of 'hash' is
	// transferred to the config item here. To disable the endpoint again, the
	// operator sets webserver.api.prometheus.token back to an empty string.
	// Like every other config change, this holds lock_config() from the copy
	// until the file is written, so a concurrent PATCH cannot install a copy
	// holding the previous token
	lock_config();
	struct config newconf;
	duplicate_config(&newconf, &config);
	struct conf_item *new_item = &newconf.webserver.api.prometheus.token;
	if(new_item->t == CONF_STRING_ALLOCATED)
		free(new_item->v.s);
	new_item->v.s = hash;
	new_item->t = CONF_STRING_ALLOCATED;
	hash = NULL;
	// Dated like any other change, so the token reaches the other members
	// along with the credentials. A token written to pihole.toml meanwhile
	// wins over this one, the one shown would not work then
	const char *stored = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(tjson, "hash"));
	const bool saved = save_config(&newconf) && stored != NULL &&
	                   strcmp(config.webserver.api.prometheus.token.v.s, stored) == 0;
	if(saved)
		config_stamp_local_change();
	unlock_config();

	if(!saved)
	{
		cJSON_Delete(tjson);
		return send_json_error(api,
		                       500,
		                       "internal_error",
		                       "Failed to save Prometheus token",
		                       "Check FTL.log for details");
	}

	// Send JSON response
	cJSON *json = cJSON_CreateObject();
	JSON_ADD_ITEM_TO_OBJECT(json, "prometheus", tjson);
	JSON_SEND_OBJECT(json);
}

#if 0
#define RFC6238_TESTKEY "12345678901234567890"
#define RFC6238_TESTTIME 59
#define RFC6238_TESTTOTP 94287082

int test_totp(struct ftl_conn *api)
{
	// Generate base32 secret
	uint8_t secret[sizeof(RFC6238_TESTKEY)-1];
	for(size_t i = 0; i < sizeof(secret); i++)
		secret[i] = RFC6238_TESTKEY[i];

	// Encode base32 secret
	char base32_secret[sizeof(secret)*8/5+1];
	if(!encode_uint8_t_array_to_base32(secret, sizeof(secret), base32_secret, sizeof(base32_secret)))
		return false;

	// Decode base32 secret
	uint8_t decoded_secret[sizeof(RFC6238_TESTKEY)-1];
	if(!decode_base32_to_uint8_array(base32_secret, decoded_secret, sizeof(decoded_secret)))
		return false;

	// Get test time
	const time_t now = RFC6238_TESTTIME;

	// Verify code for the current time and the previous and next time step
	for(int i = -1; i <= 1; i++)
	{
		// Verify code
		const time_t t = now + i*RFC6238_X;
		if(totp(decoded_secret, sizeof(decoded_secret), t) == RFC6238_TESTTOTP)
			log_info("Code is valid for time %ld", t);
	}

	return 200;
}
#endif
