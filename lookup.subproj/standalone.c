/*
 * Standalone adapter for Apple's file_module and per-thread result storage.
 * SPDX-License-Identifier: APSL-2.0
 */
#include "si_module.h"
#include "thread_data.h"
#include <errno.h>
#include <stdio.h>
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

/* Match libinfo.c's local account-name helpers without a service lookup. */
struct group *getgrgid(gid_t gid)
{
    si_mod_t *si = si_module_static_file();
    return result(CATEGORY_GROUP, si->vtable->sim_group_bygid(si, gid));
}
char *user_from_uid(uid_t uid, int nouser)
{
    static _Thread_local char buf[32];
    struct passwd *pw = getpwuid(uid);
    if (pw) return pw->pw_name;
    if (nouser) return NULL;
    snprintf(buf, sizeof(buf), "%u", uid);
    return buf;
}
char *group_from_gid(gid_t gid, int nogroup)
{
    static _Thread_local char buf[32];
    struct group *gr = getgrgid(gid);
    if (gr) return gr->gr_name;
    if (nogroup) return NULL;
    snprintf(buf, sizeof(buf), "%u", gid);
    return buf;
}

void setpwent(void) { LI_set_thread_list(CATEGORY_USER, NULL); }
void endpwent(void) { LI_set_thread_list(CATEGORY_USER, NULL); }
struct passwd *getpwent(void)
{
    si_list_t *list = LI_get_thread_list(CATEGORY_USER);
    if (!list) {
        si_mod_t *si = si_module_static_file();
        list = si->vtable->sim_user_all(si);
        LI_set_thread_list(CATEGORY_USER, list);
    }
    si_item_t *item = si_list_next(list);
    return item ? (struct passwd *)(item + 1) : NULL;
}

/* Decode the local compatibility UUID forms documented in membership.c.
 * Arbitrary directory-service UUIDs have no mapping in a file-only backend. */
int mbr_uuid_to_id(const unsigned char uu[16], id_t *id, int *isgid)
{
    static const unsigned char user[12] = {255,255,238,238,221,221,204,204,187,187,170,170};
    static const unsigned char group[12] = {171,205,239,171,205,239,171,205,239,171,205,239};
    if (!uu || !id || !isgid) return EINVAL;
    if (!memcmp(uu, user, sizeof(user))) *isgid = 0;
    else if (!memcmp(uu, group, sizeof(group))) *isgid = 1;
    else return ENOENT;
    *id = ((uint32_t)uu[12] << 24) | ((uint32_t)uu[13] << 16) |
          ((uint32_t)uu[14] << 8) | uu[15];
    return 0;
}
