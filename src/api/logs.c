/* Pi-hole: A black hole for Internet advertisements
*  (c) 2023 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  FTL Engine
*  API Implementation /api/logs
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license. */

#include "FTL.h"
#include "webserver/http-common.h"
#include "webserver/json_macros.h"
#include "api/api.h"
// struct fifologData
#include "log.h"
#include "config/config.h"
// main_pid()
#include "signals.h"

// fifologData is allocated in shared memory for cross-fork compatibility
int api_logs(struct ftl_conn *api)
{
	// The buffer is a ring holding the last LOG_SIZE messages, message number
	// n is in slot n % LOG_SIZE
	const unsigned int next_id = fifo_log->logs[api->opts.which].next_id;
	unsigned int first = next_id > LOG_SIZE ? next_id - LOG_SIZE : 0u;
	if(api->request->query_string != NULL)
	{
		// Does the user request an ID to sent from? An ID that is no longer
		// in the buffer gets all of it, as does one ahead of next_id: an
		// internal restart starts over at 0 with the same PID
		unsigned int nextID;
		if(get_uint_var(api->request->query_string, "nextID", &nextID) &&
		   nextID > first && nextID <= next_id)
			first = nextID;
	}

	// Process data
	cJSON *json = JSON_NEW_OBJECT();
	cJSON *log = JSON_NEW_ARRAY();
	for(unsigned int id = first; id < next_id; id++)
	{
		const unsigned int i = id % LOG_SIZE;
		if(fifo_log->logs[api->opts.which].timestamp[i] < 1.0)
		{
			// Empty since the last log flush
			continue;
		}

		cJSON *entry = JSON_NEW_OBJECT();
		JSON_ADD_NUMBER_TO_OBJECT(entry, "timestamp", fifo_log->logs[api->opts.which].timestamp[i]);
		// New messages may overwrite the slot at any time. The last byte of a
		// slot is always zero, so a copy of all of it is terminated
		char message[MAX_MSG_FIFO];
		memcpy(message, fifo_log->logs[api->opts.which].message[i], sizeof(message));
		JSON_COPY_STR_TO_OBJECT(entry, "message", message);
		JSON_REF_STR_IN_OBJECT(entry, "prio", fifo_log->logs[api->opts.which].prio[i]);
		JSON_ADD_ITEM_TO_ARRAY(log, entry);
	}
	JSON_ADD_ITEM_TO_OBJECT(json, "log", log);
	JSON_ADD_NUMBER_TO_OBJECT(json, "nextID", next_id);
	JSON_ADD_NUMBER_TO_OBJECT(json, "pid", main_pid());

	// Add file name. A concurrent config change frees the strings of the
	// config it replaces, so the reply gets a copy made under the lock
	lock_config();
	const char *logfile = NULL;
	switch(api->opts.which)
	{
		case FIFO_FTL:
			logfile = config.files.log.ftl.v.s;
			break;
		case FIFO_DNSMASQ:
			logfile = config.files.log.dnsmasq.v.s;
			break;
		case FIFO_WEBSERVER:
			logfile = config.files.log.webserver.v.s;
			break;
		case FIFO_MAX:
			// This should never happen
			break;
	}
	cJSON *file = logfile != NULL ? cJSON_CreateString(logfile) : cJSON_CreateNull();
	unlock_config();
	if(file == NULL)
	{
		cJSON_Delete(json);
		send_http_internal_error(api);
		log_err("Failed to add the log file name to the reply");
		return 500;
	}
	JSON_ADD_ITEM_TO_OBJECT(json, "file", file);

	// Send data
	JSON_SEND_OBJECT(json);
}
