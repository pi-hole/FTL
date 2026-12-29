/* Pi-hole FTL cluster regression tests. Licensed under the EUPL. */
#include "cluster/election.h"
#include <assert.h>

int main(void)
{
	struct cluster_priority server = { .priority = 100, .healthy = true };
	struct cluster_priority pi = { .priority = 50, .healthy = true };
	struct cluster_candidate nodes[] = {
		{ "b", &server, false, true }, { "a", &pi, false, true }
	};

	// A vacancy, a legacy member, an incumbent and a returning server.
	assert(cluster_elect(nodes, 2, true, false, false, false) == 0);
	assert(cluster_elect(nodes, 2, false, true, false, false) == 1);
	nodes[1].incumbent = true;
	assert(cluster_elect(nodes, 2, true, false, false, false) == 1);
	assert(cluster_elect(nodes, 2, true, true, false, false) == 0);
	nodes[0].confirmed = false;
	assert(cluster_elect(nodes, 2, true, true, false, false) == 1);
	nodes[0].confirmed = true;
	nodes[0].incumbent = true;
	assert(cluster_elect(nodes, 2, true, true, false, false) == 1);
	nodes[1].incumbent = false;
	pi.priority = 100;
	assert(cluster_elect(nodes, 2, true, true, false, false) == 0);
	pi.priority = 50;

	// Gravity moves DNS alone, and only to a confirmed, available peer.
	server.gravity = true;
	assert(cluster_elect(nodes, 1, true, false, false, true) == 0);
	assert(cluster_elect(nodes, 2, true, false, false, true) == 1);
	assert(cluster_elect(nodes, 2, true, false, false, false) == 0);
	nodes[1].confirmed = false;
	assert(cluster_elect(nodes, 2, true, false, false, true) == 0);
	nodes[1].confirmed = true;
	pi.gravity = true;
	assert(cluster_elect(nodes, 2, true, false, false, true) == 0);
	server.gravity = pi.gravity = false;

	struct cluster_pressure history = { 0 };
	server.cpu = 30;
	server.dns_ms = 1;
	for(int i = 0; i <= 60; i += 10)
		cluster_measure(&history, &server, i, 10);
	assert(!server.overloaded);
	server.dns_ms = 30;
	for(int i = 70; i < 130; i += 10)
		cluster_measure(&history, &server, i, 10);
	assert(!server.overloaded);
	cluster_measure(&history, &server, 130, 10);
	assert(server.overloaded);
	assert(cluster_elect(nodes, 2, true, false, true, false) == 1);
	server.cooldown = true;
	assert(cluster_elect(nodes, 2, true, false, true, false) == 0);
	nodes[0].incumbent = false;
	assert(cluster_elect(nodes, 2, true, false, true, false) == 1);
	nodes[0].incumbent = true;
	server.cooldown = false;
	pi.healthy = false;
	assert(cluster_elect(nodes, 2, true, true, true, false) == 0);
	pi.overloaded = true;
	assert(cluster_elect(nodes, 2, true, true, true, false) == 0);

	// Unknown readings cannot establish recovery. A gap resets the timer.
	server.load = server.cpu = server.io = server.memory = -1;
	server.dns_ms = 1;
	for(int i = 140; i <= 450; i += 10)
		cluster_measure(&history, &server, i, 10);
	assert(server.overloaded);
	server.load = 0.3;
	cluster_measure(&history, &server, 460, 10);
	for(int i = 600; i < 900; i += 10)
		cluster_measure(&history, &server, i, 10);
	assert(server.overloaded);
	cluster_measure(&history, &server, 900, 10);
	assert(!server.overloaded && server.healthy);
}
