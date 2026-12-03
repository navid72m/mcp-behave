/* Read-only check of the target_pids map owned by a controlled collector. */
#include <bpf/bpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Exit 0 means present, 1 absent, 2 not the membership map, 3 error. */
int main(int argc, char **argv) {
    if (argc != 3) return 3;
    int fd = bpf_map_get_fd_by_id((uint32_t)strtoul(argv[1], NULL, 10));
    if (fd < 0) return 3;
    struct bpf_map_info info = {0};
    uint32_t size = sizeof(info);
    int status = 3;
    if (bpf_obj_get_info_by_fd(fd, &info, &size) == 0) {
        if (strcmp((const char *)info.name, "target_pids") != 0) {
            status = 2;
        } else {
            uint32_t key = (uint32_t)strtoul(argv[2], NULL, 10);
            uint64_t value = 0;
            if (bpf_map_lookup_elem(fd, &key, &value) == 0 && value) status = 0;
            else if (errno == ENOENT) status = 1;
        }
    }
    close(fd);
    return status;
}
