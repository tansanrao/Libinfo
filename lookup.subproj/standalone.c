/*
 * Standalone adapter for Apple's file_module and per-thread result storage.
 * SPDX-License-Identifier: APSL-2.0
 */
#include "si_module.h"
#include "thread_data.h"
#include <errno.h>
#include <unistd.h>
#include <sys/param.h>

extern si_mod_t *si_module_static_file(void);

static void *
result(uint32_t category, si_item_t *item)
{
    LI_set_thread_item(category + 100, item);
    return item ? (void *)(item + 1) : NULL;
}

struct passwd *getpwnam(const char *name)
{
    si_mod_t *si = si_module_static_file();
    return result(CATEGORY_USER, si->vtable->sim_user_byname(si, name));
}

struct passwd *getpwuid(uid_t uid)
{
    si_mod_t *si = si_module_static_file();
    return result(CATEGORY_USER, si->vtable->sim_user_byuid(si, uid));
}

struct group *getgrnam(const char *name)
{
    si_mod_t *si = si_module_static_file();
    return result(CATEGORY_GROUP, si->vtable->sim_group_byname(si, name));
}

int initgroups(const char *name, int basegid)
{
    si_mod_t *si = si_module_static_file();
    si_item_t *item = si->vtable->sim_grouplist(si, name, NGROUPS);
    if (!item) return -1;
    si_grouplist_t *list = (void *)(item + 1);
    gid_t groups[NGROUPS] = { (gid_t)basegid };
    unsigned count = 1;
    for (unsigned i = 0; i < list->gl_count; ++i) {
        gid_t gid = list->gl_gid[i];
        unsigned j;
        for (j = 0; j < count && groups[j] != gid; ++j) {}
        if (j != count) continue;
        if (count == NGROUPS) {
            si_item_release(item);
            errno = EINVAL;
            return -1;
        }
        groups[count++] = gid;
    }
    si_item_release(item);
    return setgroups(count, groups);
}
