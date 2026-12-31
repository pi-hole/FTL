/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Config password prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef PASSWORD_H
#define PASSWORD_H
#include <stdbool.h>
// uint8_t
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

void sha256_raw_to_hex(uint8_t *data, char *buffer);
char *sha256_hex(const char *input) __attribute__((malloc));
bool valid_sha256_hex(const char *hash) __attribute__((pure));
void body_sha256_hex(const char *data, const size_t len, char *out);
char *create_password(const char *password) __attribute__((malloc));
bool get_secure_randomness(uint8_t *buffer, const size_t length);
enum password_result verify_login(const char *password);
bool password_is_set(void);
enum password_result verify_password(const char *password, const char *pwhash, const bool rate_limiting, bool *legacy);
bool count_password_attempt(void);
int run_performance_test(void);
bool set_and_check_password(struct conf_item *conf_item, const char *password);
bool generate_password(char **password, char **pwhash);
bool create_cli_password(void);
bool remove_cli_password(void);

// The shared secret the nodes of a cluster authenticate to each other with. It
// is stored in its own file instead of in pihole.toml so it is neither
// world-readable nor served by the API. Only its owner may read it, as it can
// set the web interface password while the credentials are synchronized
#define CLUSTER_SECRET_FILE "/etc/pihole/cluster_secret"

// One signed request is enough to test guesses of the secret against offline,
// so it has to be too long to guess. FTL generates 256 bits; this only bounds
// what a hand-written file may be
#define CLUSTER_SECRET_MINLEN 32
// Long enough for the generated secret and for anything an administrator writes
// into the file by hand - create_cluster_secret() reads at most this much
#define CLUSTER_SECRET_LEN 256
bool create_cluster_secret(void);

// Take over the secret of the cluster this node is joining
bool adopt_cluster_secret(const char *secret);
// Copied out rather than handed out: a node joining a cluster replaces the
// secret from a webserver thread while the cluster thread is signing with it
bool cluster_secret_copy(char *buf, const size_t buflen);

enum password_result {
	PASSWORD_INCORRECT = 0,
	PASSWORD_CORRECT = 1,
	APPPASSWORD_CORRECT = 2,
	CLIPASSWORD_CORRECT = 3,
	NO_PASSWORD_SET = 4,
	PASSWORD_RATE_LIMITED = -1
} __attribute__((packed));

// The maximum number of password attempts per second
#define MAX_PASSWORD_ATTEMPTS_PER_SECOND 3

#endif //PASSWORD_H
