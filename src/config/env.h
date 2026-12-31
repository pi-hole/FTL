/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  Environment-related prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef CONFIG_ENV_H
#define CONFIG_ENV_H

#include "FTL.h"
// union conf_value
#include "config.h"
// type toml_table_t
#include "tomlc17/tomlc17.h"

#define FTLCONF_PREFIX "FTLCONF_"

void getEnvVars(void);
void freeEnvVars(void);
void printFTLenv(void);
bool has_env_value(const struct conf_item *conf_item) __attribute__((pure));
bool readEnvValue(struct conf_item *conf_item, struct config *newconf, cJSON *forced_vars, bool *reset)  __attribute__((nonnull(1,2,3)));
void applyEnvVars(struct config *conf);
cJSON *read_forced_vars(const unsigned int version);

#endif //CONFIG_ENV_H
