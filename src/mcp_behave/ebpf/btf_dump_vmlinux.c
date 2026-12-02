// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Minimal libbpf BTF-to-vmlinux.h generator (avoids hard dependency on bpftool). */
#include <stdio.h>
#include <stdlib.h>
#include <bpf/btf.h>

static void dump_printf(void *ctx, const char *fmt, va_list args) {
    vfprintf((FILE *)ctx, fmt, args);
}

int main(int argc, char **argv) {
    const char *btf_path = argc > 1 ? argv[1] : "/sys/kernel/btf/vmlinux";
    struct btf *btf = btf__parse(btf_path, NULL);
    if (!btf) {
        fprintf(stderr, "Failed to parse BTF from %s\n", btf_path);
        return 1;
    }

    struct btf_dump *d = btf_dump__new(btf, dump_printf, stdout, NULL);
    if (!d) {
        fprintf(stderr, "Failed to create btf_dump\n");
        btf__free(btf);
        return 1;
    }

    printf("#ifndef __VMLINUX_H__\n#define __VMLINUX_H__\n\n");
    printf("#ifndef BPF_NO_PRESERVE_ACCESS_INDEX\n#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)\n#endif\n\n");

    int nr = btf__type_cnt(btf);
    for (int id = 1; id < nr; id++) {
        if (btf_dump__dump_type(d, id) < 0) {
            fprintf(stderr, "Warning: failed to dump type %d\n", id);
        }
    }

    printf("\n#ifndef BPF_NO_PRESERVE_ACCESS_INDEX\n#pragma clang attribute pop\n#endif\n");
    printf("#endif /* __VMLINUX_H__ */\n");

    btf_dump__free(d);
    btf__free(btf);
    return 0;
}
