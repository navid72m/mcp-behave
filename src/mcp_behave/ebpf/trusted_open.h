// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
#ifndef MCP_BEHAVE_TRUSTED_OPEN_H
#define MCP_BEHAVE_TRUSTED_OPEN_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Component-wise O_NOFOLLOW directory walk rejecting symlinks, non-regular targets,
 * group/world-writable modes, and (when require_root_owner is true) non-root ownership.
 */
static int open_trusted_no_symlinks(const char *abs_path, bool require_root_owner) {
    if (!abs_path || abs_path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    int dir_fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) return -1;

    char *copy = strdup(abs_path + 1);
    if (!copy) {
        close(dir_fd);
        return -1;
    }

    char *p = copy;
    while (p && *p) {
        char *slash = strchr(p, '/');
        if (slash) *slash = '\0';
        if (*p == '\0' || strcmp(p, ".") == 0 || strcmp(p, "..") == 0) {
            free(copy);
            close(dir_fd);
            errno = EINVAL;
            return -1;
        }
        bool is_last = (slash == NULL || *(slash + 1) == '\0');
        int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (is_last ? 0 : O_DIRECTORY);
        int next_fd = openat(dir_fd, p, flags);
        close(dir_fd);
        if (next_fd < 0) {
            free(copy);
            return -1;
        }
        struct stat st;
        if (fstat(next_fd, &st) != 0) {
            close(next_fd);
            free(copy);
            return -1;
        }
        if (is_last ? !S_ISREG(st.st_mode) : !S_ISDIR(st.st_mode)) {
            close(next_fd);
            free(copy);
            errno = EINVAL;
            return -1;
        }
        if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0 || (require_root_owner && st.st_uid != 0)) {
            close(next_fd);
            free(copy);
            errno = EACCES;
            return -1;
        }
        dir_fd = next_fd;
        if (!slash) break;
        p = slash + 1;
    }
    free(copy);
    return dir_fd;
}

#endif
