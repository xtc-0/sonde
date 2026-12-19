#ifndef LIBBPF_UPROBE_H__
#define LIBBPF_UPROBE_H__

#include <stdio.h>
#include <errno.h>
#include <stdbool.h>
#include <bpf/libbpf.h>

#define __ATTACH_UPROBE(skel, path, pid, sym_name, prog_name, is_retprobe) \
	do { \
		LIBBPF_OPTS(bpf_uprobe_opts, uprobe_opts, \
				.func_name = #sym_name, \
				.retprobe = is_retprobe); \
		skel->links.prog_name = bpf_program__attach_uprobe_opts( \
				skel->progs.prog_name, \
				(pid), \
				(path), \
				0, \
				&uprobe_opts); \
	} while (false)


#define __CHECK_UPROBE_PROGRAM(skel, prog_name) \
	do { \
		if (!skel->links.prog_name) { \
			perror("no program attached for " #prog_name); \
			return -errno; \
		} \
	} while (false)


#define __ATTACH_UPROBE_CHECKED(skel, path, pid, sym_name, prog_name, is_retprobe) \
	do { \
		__ATTACH_UPROBE(skel, path, pid, sym_name, prog_name, is_retprobe); \
		__CHECK_UPROBE_PROGRAM(skel, prog_name); \
	} while (false)


#define ATTACH_UPROBE(skel, path, pid, sym_name, prog_name) __ATTACH_UPROBE(skel, path, pid, sym_name, prog_name, false)
#define ATTACH_URETPROBE(skel, path, pid, sym_name, prog_name) __ATTACH_UPROBE(skel, path, pid, sym_name, prog_name, true)

#define ATTACH_UPROBE_CHECKED(skel, path, pid, sym_name, prog_name) __ATTACH_UPROBE_CHECKED(skel, path, pid, sym_name, prog_name, false)
#define ATTACH_URETPROBE_CHECKED(skel, path, pid, sym_name, prog_name) __ATTACH_UPROBE_CHECKED(skel, path, pid, sym_name, prog_name, true)


#endif // LIBBPF_UPROBE_H__