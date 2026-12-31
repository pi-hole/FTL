/* Pi-hole: A black hole for Internet advertisements
*  (c) 2021 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  TOML config writer prototypes
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */
#ifndef TOML_WRITER_H
#define TOML_WRITER_H

struct config;
bool save_config(struct config *candidate);
bool writeFTLtoml(const bool verbose, FILE *fp);

// Merge external edits and keep the lock until derived files are ready.
bool lock_config_install(int *fd, struct config *candidate, bool *restart);
bool save_locked_config(struct config *candidate, bool verbose);
void release_install_lock(int *fd);

#endif //TOML_WRITER_H
