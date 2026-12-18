/*
 * Ava Info Conseils
 *
 * Author: Antonin Do Souto
 * Contact: antonindosouto@gmail.com
 *
 * Copyright (c) 2026 Antonin Do Souto
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "agent.h"
#include <stdio.h>
#include <string.h>

const char* const program_names[PROGRAM_COUNT] = {
    [PROGRAM_EXEC] = "obs_execs",
    [PROGRAM_FORK] = "obs_forks",
    [PROGRAM_EXIT] = "obs_exits",
    [PROGRAM_ENTER_OPENAT] = "handle_enter_openat",
    [PROGRAM_EXIT_OPENAT] = "handle_exit_openat",
};

void handle_process_event(Agent* agent, struct event* e) {
	Process* processes = agent->processes;

	Process p = {
	    .pid = e->pid,
	    .tid = e->tid,
	    .ppid = e->ppid,
	    .ptid = e->ptid,
	    .start_time_ns = e->start_time_ns,
	    .parent_start_time_ns = e->p_start_time_ns,
	    .timestamp_ns = e->timestamp_ns,
	    .exit_time_ns = 0,
	    .exec_history = NULL,
	    .status = 0,
	    .parent = NULL,
	    .popped_er = 0,
	    .failed_add = 0,
	};

	memcpy(p.comm, e->comm, sizeof(e->comm));

	switch (e->type) {
	case EVENT_EXEC:
		p.status = STATUS_RUNNING;
		if (add_process(processes, p))
			printf("EXEC pid=%u comm=%s\n", e->pid, e->comm);
		else
			fprintf(stderr, "Failed to add the EXEC pid=%u comm=%s\n", e->pid, e->comm);
		break;
	case EVENT_FORK:
		p.status = STATUS_RUNNING;
		if (!ensure_parent(processes, e)) {
			fprintf(stderr, "Failed to ensure parent ppid=%u ptid=%u for child pid=%u\n", e->ppid, e->ptid, e->pid);
			break;
		}
		if (add_process(processes, p))
			printf("FORK parent=%u child=%u comm=%s\n", e->ppid, e->pid, e->comm);
		else
			fprintf(stderr, "Failed to add the FORK parent=%u child=%u comm=%s\n", e->ppid, e->pid, e->comm);
		break;
	case EVENT_EXIT:
		if (!exit_process(processes, p))
			fprintf(stderr, "EXIT: task not found pid=%u tid=%u\n", e->pid, e->tid);
		printf("EXIT pid=%u comm=%s\n", e->pid, e->comm);
		break;
	case EVENT_THREAD:
		p.status = STATUS_RUNNING;
		if (add_process(processes, p))
			printf("THREAD tgid=%u tid=%u creator_tid=%u comm=%s\n", e->pid, e->tid, e->ptid, e->comm);
		else
			fprintf(stderr, "Failed to add the THREAD tgid=%u tid=%u creator_tid=%u comm=%s\n", e->pid, e->tid, e->ptid,
			        e->comm);
		break;
	}
}
void handle_openat_event(Agent* agent, const struct event* e) {}
