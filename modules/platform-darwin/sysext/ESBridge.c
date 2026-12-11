#ifdef __APPLE__
#include <AvailabilityMacros.h>
#include <EndpointSecurity/EndpointSecurity.h>
#include <bsm/libbsm.h>
#include <dispatch/dispatch.h>
#include <os/lock.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include "ESBridge.h"

static es_client_t *g_client = NULL;
static dispatch_queue_t g_worker_queue = NULL;
static os_unfair_lock g_ring_lock = OS_UNFAIR_LOCK_INIT;
static FSWatchESWireEvent g_ring[FSW_ES_RING_CAP];
static uint32_t g_ring_head = 0;
static uint32_t g_ring_tail = 0;
static uint32_t g_ring_count = 0;
static atomic_uint_fast64_t g_dropped = 0;
static atomic_bool g_running = false;
static int g_listen_fd = -1;
static int g_ctl_listen_fd = -1;
static int g_client_fd = -1;
static char g_socket_path[256] = {0};
static char g_ctl_socket_path[272] = {0};
static os_unfair_lock g_policy_lock = OS_UNFAIR_LOCK_INIT;
static FSWatchESPolicyUpdate g_policy = { .Magic = FSW_ES_POLICY_MAGIC, .SubscriptionMask = FSW_ES_SUB_ALL };

static int es_path_matches_policy(const char *path) {
    os_unfair_lock_lock(&g_policy_lock);
    uint32_t count = g_policy.RootCount;
    if (count == 0 || !path || path[0] == '\0') {
        os_unfair_lock_unlock(&g_policy_lock);
        return 1;
    }
    int matched = 0;
    for (uint32_t i = 0; i < count && i < FSW_ES_MAX_POLICY_ROOTS; i++) {
        size_t rlen = strnlen(g_policy.Roots[i], FSW_ES_MAX_PATH);
        if (rlen > 0 && strncmp(path, g_policy.Roots[i], rlen) == 0) {
            matched = 1;
            break;
        }
    }
    os_unfair_lock_unlock(&g_policy_lock);
    return matched;
}

static int apply_es_subscriptions(uint32_t mask) {
    if (!g_client) return -1;
    es_event_type_t events[32];
    uint32_t n = 0;
    if (mask == 0) mask = FSW_ES_SUB_ALL;
    if (mask & FSW_ES_SUB_OPEN)       { events[n++] = ES_EVENT_TYPE_AUTH_OPEN; events[n++] = ES_EVENT_TYPE_NOTIFY_OPEN; }
    if (mask & FSW_ES_SUB_CREATE)     { events[n++] = ES_EVENT_TYPE_AUTH_CREATE; events[n++] = ES_EVENT_TYPE_NOTIFY_CREATE; }
    if (mask & FSW_ES_SUB_READDIR)    { events[n++] = ES_EVENT_TYPE_AUTH_READDIR; events[n++] = ES_EVENT_TYPE_NOTIFY_READDIR; events[n++] = ES_EVENT_TYPE_AUTH_READLINK; events[n++] = ES_EVENT_TYPE_NOTIFY_READLINK; }
    if (mask & FSW_ES_SUB_RENAME)     { events[n++] = ES_EVENT_TYPE_AUTH_RENAME; events[n++] = ES_EVENT_TYPE_NOTIFY_RENAME; }
    if (mask & FSW_ES_SUB_UNLINK)     { events[n++] = ES_EVENT_TYPE_AUTH_UNLINK; events[n++] = ES_EVENT_TYPE_NOTIFY_UNLINK; }
    if (mask & FSW_ES_SUB_SETACL)     { events[n++] = ES_EVENT_TYPE_AUTH_SETACL; events[n++] = ES_EVENT_TYPE_NOTIFY_SETACL; }
    if (mask & FSW_ES_SUB_TRUNCATE)   { events[n++] = ES_EVENT_TYPE_AUTH_TRUNCATE; events[n++] = ES_EVENT_TYPE_NOTIFY_TRUNCATE; }
    if (mask & FSW_ES_SUB_COPY_CLONE) { events[n++] = ES_EVENT_TYPE_AUTH_CLONE; events[n++] = ES_EVENT_TYPE_NOTIFY_CLONE;
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 120000
        events[n++] = ES_EVENT_TYPE_AUTH_COPYFILE; events[n++] = ES_EVENT_TYPE_NOTIFY_COPYFILE;
#endif
    }
    if (mask & FSW_ES_SUB_EXEC)       { events[n++] = ES_EVENT_TYPE_AUTH_EXEC; events[n++] = ES_EVENT_TYPE_NOTIFY_EXEC; }
    if (mask & FSW_ES_SUB_META_SECURITY) {
        events[n++] = ES_EVENT_TYPE_NOTIFY_SETMODE;
        events[n++] = ES_EVENT_TYPE_NOTIFY_SETOWNER;
        events[n++] = ES_EVENT_TYPE_NOTIFY_SETFLAGS;
        events[n++] = ES_EVENT_TYPE_NOTIFY_SETEXTATTR;
    }
    if (mask & FSW_ES_SUB_WRITE)      { events[n++] = ES_EVENT_TYPE_NOTIFY_WRITE; events[n++] = ES_EVENT_TYPE_NOTIFY_CLOSE; }
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 130000
    events[n++] = ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN;
    events[n++] = ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT;
#endif
    es_unsubscribe_all(g_client);
    return (es_subscribe(g_client, events, n) == ES_RETURN_SUCCESS) ? 0 : -1;
}

static void copy_es_string(char *dst, size_t dst_sz, es_string_token_t tok) {
    if (!dst || dst_sz == 0) return;
    dst[0] = '\0';
    if (!tok.data || tok.length == 0) return;
    size_t n = tok.length < (dst_sz - 1) ? tok.length : (dst_sz - 1);
    memcpy(dst, tok.data, n);
    dst[n] = '\0';
}

static void enqueue_wire_event(const FSWatchESWireEvent *ev) {
    os_unfair_lock_lock(&g_ring_lock);
    if (g_ring_count >= FSW_ES_RING_CAP) {
        atomic_fetch_add(&g_dropped, 1);
        os_unfair_lock_unlock(&g_ring_lock);
        return;
    }
    memcpy(&g_ring[g_ring_tail], ev, sizeof(FSWatchESWireEvent));
    g_ring_tail = (g_ring_tail + 1) % FSW_ES_RING_CAP;
    g_ring_count++;
    os_unfair_lock_unlock(&g_ring_lock);

    if (g_worker_queue) {
        dispatch_async(g_worker_queue, ^{
            FSWatchESWireEvent item;
            os_unfair_lock_lock(&g_ring_lock);
            if (g_ring_count == 0) {
                os_unfair_lock_unlock(&g_ring_lock);
                return;
            }
            memcpy(&item, &g_ring[g_ring_head], sizeof(item));
            g_ring_head = (g_ring_head + 1) % FSW_ES_RING_CAP;
            g_ring_count--;
            os_unfair_lock_unlock(&g_ring_lock);

            item.DroppedCount = atomic_load(&g_dropped);
            if (g_client_fd >= 0) {
                ssize_t wrote = send(g_client_fd, &item, sizeof(item), 0);
                if (wrote != sizeof(item)) {
                    close(g_client_fd);
                    g_client_fd = -1;
                    atomic_fetch_add(&g_dropped, 1);
                }
            }
        });
    }
}

static void populate_process_and_audit(FSWatchESWireEvent *out, const es_process_t *proc) {
    if (!proc) return;
    audit_token_t tok = proc->audit_token;
    out->PID = (uint32_t)audit_token_to_pid(tok);
    out->PIDVersion = audit_token_to_pidversion(tok);
    out->PPID = (uint32_t)proc->ppid;
    out->OriginalPPID = (uint32_t)proc->original_ppid;
    out->UID = (uint32_t)audit_token_to_ruid(tok);
    out->EUID = (uint32_t)audit_token_to_euid(tok);
    out->GID = (uint32_t)audit_token_to_rgid(tok);
    out->EGID = (uint32_t)audit_token_to_egid(tok);
    out->AuditUID = (uint32_t)audit_token_to_auid(tok);
    out->SessionID = (uint32_t)audit_token_to_asid(tok);
    out->ProcStartSec = proc->start_time.tv_sec;
    out->ProcStartNsec = proc->start_time.tv_usec * 1000LL;
    out->CodesigningFlags = proc->codesigning_flags;
    out->IsPlatformBinary = proc->is_platform_binary ? 1 : 0;
    out->IsESClient = proc->is_es_client ? 1 : 0;
    if (proc->executable) {
        copy_es_string(out->Executable, sizeof(out->Executable), proc->executable->path);
    }
    copy_es_string(out->SigningID, sizeof(out->SigningID), proc->signing_id);
    copy_es_string(out->TeamID, sizeof(out->TeamID), proc->team_id);
    for (int i = 0; i < 20; i++) {
        snprintf(&out->CDHash[i * 2], 3, "%02x", proc->cdhash[i]);
    }
    if (proc->responsible_audit_token.val[5] != 0) {
        out->ResponsiblePID = (uint32_t)audit_token_to_pid(proc->responsible_audit_token);
        out->ResponsiblePIDVersion = audit_token_to_pidversion(proc->responsible_audit_token);
    }
}

static void respond_monitor_only(es_client_t *client, const es_message_t *msg) {
    if (msg->action_type != ES_ACTION_TYPE_AUTH) {
        return;
    }
    // Strictly monitor-only: respond immediately within Apple deadline without caching
    // so normal OS VFS/MAC/sandbox controls decide access and subsequent attempts stay observable.
    if (msg->event_type == ES_EVENT_TYPE_AUTH_OPEN) {
        es_respond_flags_result(client, msg, UINT32_MAX, false);
    } else {
        es_respond_auth_result(client, msg, ES_AUTH_RESULT_ALLOW, false);
    }
}

static void handle_es_message(es_client_t *client, const es_message_t *msg) {
    // Retain message cleanly for synchronous copy; release before return.
    es_retain_message(msg);

    FSWatchESWireEvent ev;
    memset(&ev, 0, sizeof(ev));
    ev.SeqNum = msg->seq_num;
    ev.GlobalSeqNum = msg->global_seq_num;
    ev.TimestampSec = msg->time.tv_sec;
    ev.TimestampNsec = msg->time.tv_nsec;
    ev.DeadlineMach = msg->deadline;
    ev.Phase = (msg->action_type == ES_ACTION_TYPE_AUTH) ? FSW_ES_PHASE_ATTEMPT : FSW_ES_PHASE_RESULT;
    populate_process_and_audit(&ev, msg->process);

    switch (msg->event_type) {
    case ES_EVENT_TYPE_AUTH_OPEN:
        ev.EventCode = FSW_ES_OP_AUTH_OPEN;
        ev.RequestedFlags = (uint32_t)msg->event.open.fflag;
        if (msg->event.open.file) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.open.file->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_OPEN:
        ev.EventCode = FSW_ES_OP_NOTIFY_OPEN;
        ev.RequestedFlags = (uint32_t)msg->event.open.fflag;
        if (msg->event.open.file) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.open.file->path);
        break;
    case ES_EVENT_TYPE_AUTH_CREATE:
        ev.EventCode = FSW_ES_OP_AUTH_CREATE;
        if (msg->event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE && msg->event.create.destination.existing_file) {
            copy_es_string(ev.Path, sizeof(ev.Path), msg->event.create.destination.existing_file->path);
        } else if (msg->event.create.destination_type == ES_DESTINATION_TYPE_NEW_PATH && msg->event.create.destination.new_path.dir) {
            copy_es_string(ev.Path, sizeof(ev.Path), msg->event.create.destination.new_path.dir->path);
            ev.Mode = (uint32_t)msg->event.create.destination.new_path.mode;
        }
        break;
    case ES_EVENT_TYPE_NOTIFY_CREATE:
        ev.EventCode = FSW_ES_OP_NOTIFY_CREATE;
        if (msg->event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE && msg->event.create.destination.existing_file) {
            copy_es_string(ev.Path, sizeof(ev.Path), msg->event.create.destination.existing_file->path);
        } else if (msg->event.create.destination_type == ES_DESTINATION_TYPE_NEW_PATH && msg->event.create.destination.new_path.dir) {
            copy_es_string(ev.Path, sizeof(ev.Path), msg->event.create.destination.new_path.dir->path);
        }
        break;
    case ES_EVENT_TYPE_AUTH_READDIR:
        ev.EventCode = FSW_ES_OP_AUTH_READDIR;
        if (msg->event.readdir.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.readdir.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_READDIR:
        ev.EventCode = FSW_ES_OP_NOTIFY_READDIR;
        if (msg->event.readdir.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.readdir.target->path);
        break;
    case ES_EVENT_TYPE_AUTH_READLINK:
        ev.EventCode = FSW_ES_OP_AUTH_READLINK;
        if (msg->event.readlink.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.readlink.source->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_READLINK:
        ev.EventCode = FSW_ES_OP_NOTIFY_READLINK;
        if (msg->event.readlink.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.readlink.source->path);
        break;
    case ES_EVENT_TYPE_AUTH_RENAME:
        ev.EventCode = FSW_ES_OP_AUTH_RENAME;
        if (msg->event.rename.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.rename.source->path);
        if (msg->event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE && msg->event.rename.destination.existing_file) {
            copy_es_string(ev.NewPath, sizeof(ev.NewPath), msg->event.rename.destination.existing_file->path);
        } else if (msg->event.rename.destination_type == ES_DESTINATION_TYPE_NEW_PATH && msg->event.rename.destination.new_path.dir) {
            copy_es_string(ev.NewPath, sizeof(ev.NewPath), msg->event.rename.destination.new_path.dir->path);
        }
        break;
    case ES_EVENT_TYPE_NOTIFY_RENAME:
        ev.EventCode = FSW_ES_OP_NOTIFY_RENAME;
        if (msg->event.rename.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.rename.source->path);
        break;
    case ES_EVENT_TYPE_AUTH_UNLINK:
        ev.EventCode = FSW_ES_OP_AUTH_UNLINK;
        if (msg->event.unlink.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.unlink.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_UNLINK:
        ev.EventCode = FSW_ES_OP_NOTIFY_UNLINK;
        if (msg->event.unlink.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.unlink.target->path);
        break;
    case ES_EVENT_TYPE_AUTH_SETACL:
        ev.EventCode = FSW_ES_OP_AUTH_SETACL;
        if (msg->event.setacl.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.setacl.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_SETACL:
        ev.EventCode = FSW_ES_OP_NOTIFY_SETACL;
        if (msg->event.setacl.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.setacl.target->path);
        break;
    case ES_EVENT_TYPE_AUTH_TRUNCATE:
        ev.EventCode = FSW_ES_OP_AUTH_TRUNCATE;
        if (msg->event.truncate.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.truncate.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
        ev.EventCode = FSW_ES_OP_NOTIFY_TRUNCATE;
        if (msg->event.truncate.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.truncate.target->path);
        break;
    case ES_EVENT_TYPE_AUTH_CLONE:
        ev.EventCode = FSW_ES_OP_AUTH_CLONE;
        if (msg->event.clone.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.clone.source->path);
        if (msg->event.clone.target_dir) copy_es_string(ev.NewPath, sizeof(ev.NewPath), msg->event.clone.target_dir->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_CLONE:
        ev.EventCode = FSW_ES_OP_NOTIFY_CLONE;
        if (msg->event.clone.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.clone.source->path);
        break;
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 120000
    case ES_EVENT_TYPE_AUTH_COPYFILE:
        ev.EventCode = FSW_ES_OP_AUTH_COPYFILE;
        if (msg->event.copyfile.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.copyfile.source->path);
        if (msg->event.copyfile.target_dir) copy_es_string(ev.NewPath, sizeof(ev.NewPath), msg->event.copyfile.target_dir->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_COPYFILE:
        ev.EventCode = FSW_ES_OP_NOTIFY_COPYFILE;
        if (msg->event.copyfile.source) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.copyfile.source->path);
        break;
#endif
    case ES_EVENT_TYPE_AUTH_EXEC:
        ev.EventCode = FSW_ES_OP_AUTH_EXEC;
        if (msg->event.exec.target && msg->event.exec.target->executable) {
            copy_es_string(ev.Path, sizeof(ev.Path), msg->event.exec.target->executable->path);
        }
        break;
    case ES_EVENT_TYPE_NOTIFY_EXEC:
        ev.EventCode = FSW_ES_OP_NOTIFY_EXEC;
        if (msg->event.exec.target && msg->event.exec.target->executable) {
            copy_es_string(ev.Path, sizeof(ev.Path), msg->event.exec.target->executable->path);
        }
        break;
    case ES_EVENT_TYPE_NOTIFY_SETMODE:
        ev.EventCode = FSW_ES_OP_NOTIFY_SETMODE;
        ev.Mode = (uint32_t)msg->event.setmode.mode;
        if (msg->event.setmode.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.setmode.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_SETOWNER:
        ev.EventCode = FSW_ES_OP_NOTIFY_SETOWNER;
        if (msg->event.setowner.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.setowner.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_SETFLAGS:
        ev.EventCode = FSW_ES_OP_NOTIFY_SETFLAGS;
        if (msg->event.setflags.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.setflags.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_SETEXTATTR:
        ev.EventCode = FSW_ES_OP_NOTIFY_SETEXTATTR;
        if (msg->event.setextattr.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.setextattr.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_WRITE:
        ev.EventCode = FSW_ES_OP_NOTIFY_WRITE;
        if (msg->event.write.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.write.target->path);
        break;
    case ES_EVENT_TYPE_NOTIFY_CLOSE:
        ev.EventCode = FSW_ES_OP_NOTIFY_CLOSE;
        if (msg->event.close.target) copy_es_string(ev.Path, sizeof(ev.Path), msg->event.close.target->path);
        break;
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 130000
    case ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN:
        ev.EventCode = FSW_ES_OP_NOTIFY_SSH_LOGIN;
        if (msg->event.openssh_login) {
            copy_es_string(ev.RemoteIP, sizeof(ev.RemoteIP), msg->event.openssh_login->source_address);
            copy_es_string(ev.Username, sizeof(ev.Username), msg->event.openssh_login->username);
            ev.HasRemoteIP = ev.RemoteIP[0] ? 1 : 0;
        }
        break;
    case ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT:
        ev.EventCode = FSW_ES_OP_NOTIFY_SSH_LOGOUT;
        if (msg->event.openssh_logout) {
            copy_es_string(ev.RemoteIP, sizeof(ev.RemoteIP), msg->event.openssh_logout->source_address);
            copy_es_string(ev.Username, sizeof(ev.Username), msg->event.openssh_logout->username);
            ev.HasRemoteIP = ev.RemoteIP[0] ? 1 : 0;
        }
        break;
#endif
    default:
        break;
    }

    // Respond immediately before IPC dispatch, then enqueue bounded copy asynchronously.
    respond_monitor_only(client, msg);
    if (ev.EventCode != 0) {
        if (ev.EventCode == FSW_ES_OP_NOTIFY_SSH_LOGIN || ev.EventCode == FSW_ES_OP_NOTIFY_SSH_LOGOUT || es_path_matches_policy(ev.Path)) {
            enqueue_wire_event(&ev);
        }
    }
    es_release_message(msg);
}

int fswatch_es_start(const char *socket_path, const char *expected_team_id) {
    (void)expected_team_id;
    if (atomic_load(&g_running)) return 0;

    snprintf(g_socket_path, sizeof(g_socket_path), "%s", socket_path);
    unlink(g_socket_path);

    g_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_listen_fd < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g_socket_path);
    if (bind(g_listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(g_listen_fd);
        g_listen_fd = -1;
        return -2;
    }
    chmod(g_socket_path, 0600);
    if (listen(g_listen_fd, 4) != 0) {
        close(g_listen_fd);
        g_listen_fd = -1;
        return -3;
    }

    g_worker_queue = dispatch_queue_create("com.fswatchagent.ipc", DISPATCH_QUEUE_SERIAL);
    es_new_client_result_t res = es_new_client(&g_client, ^(es_client_t *c, const es_message_t *msg) {
        handle_es_message(c, msg);
    });
    if (res != ES_NEW_CLIENT_RESULT_SUCCESS) {
        return -(100 + (int)res);
    }

    es_event_type_t events[] = {
        ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_READDIR,
        ES_EVENT_TYPE_AUTH_READLINK, ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK,
        ES_EVENT_TYPE_AUTH_SETACL, ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_CLONE,
        ES_EVENT_TYPE_AUTH_EXEC,
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 120000
        ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_NOTIFY_COPYFILE,
#endif
        ES_EVENT_TYPE_NOTIFY_OPEN, ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_READDIR,
        ES_EVENT_TYPE_NOTIFY_READLINK, ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_UNLINK,
        ES_EVENT_TYPE_NOTIFY_SETACL, ES_EVENT_TYPE_NOTIFY_SETMODE, ES_EVENT_TYPE_NOTIFY_SETOWNER,
        ES_EVENT_TYPE_NOTIFY_SETFLAGS, ES_EVENT_TYPE_NOTIFY_SETEXTATTR, ES_EVENT_TYPE_NOTIFY_TRUNCATE,
        ES_EVENT_TYPE_NOTIFY_CLONE, ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_WRITE,
        ES_EVENT_TYPE_NOTIFY_CLOSE,
#if defined(__MAC_OS_X_VERSION_MAX_ALLOWED) && __MAC_OS_X_VERSION_MAX_ALLOWED >= 130000
        ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN, ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT,
#endif
    };
    if (apply_es_subscriptions(FSW_ES_SUB_ALL) != 0) {
        es_delete_client(g_client);
        g_client = NULL;
        return -4;
    }

    // Bind authenticated control socket (<socket_path>.ctl, 0600) for dynamic policy/subscription updates.
    snprintf(g_ctl_socket_path, sizeof(g_ctl_socket_path), "%s.ctl", socket_path);
    unlink(g_ctl_socket_path);
    g_ctl_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_ctl_listen_fd >= 0) {
        struct sockaddr_un caddr;
        memset(&caddr, 0, sizeof(caddr));
        caddr.sun_family = AF_UNIX;
        snprintf(caddr.sun_path, sizeof(caddr.sun_path), "%s", g_ctl_socket_path);
        if (bind(g_ctl_listen_fd, (struct sockaddr *)&caddr, sizeof(caddr)) == 0 && listen(g_ctl_listen_fd, 4) == 0) {
            chmod(g_ctl_socket_path, 0600);
        } else {
            close(g_ctl_listen_fd);
            g_ctl_listen_fd = -1;
        }
    }

    atomic_store(&g_running, true);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        while (atomic_load(&g_running)) {
            int cfd = accept(g_listen_fd, NULL, NULL);
            if (cfd >= 0) {
                g_client_fd = cfd;
            }
        }
    });
    if (g_ctl_listen_fd >= 0) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            while (atomic_load(&g_running)) {
                int ctl = accept(g_ctl_listen_fd, NULL, NULL);
                if (ctl < 0) continue;
                FSWatchESPolicyUpdate upd;
                ssize_t n = recv(ctl, &upd, sizeof(upd), MSG_WAITALL);
                uint8_t status = 1;
                if (n == (ssize_t)sizeof(upd) && upd.Magic == FSW_ES_POLICY_MAGIC && upd.RootCount <= FSW_ES_MAX_POLICY_ROOTS) {
                    int valid = 1;
                    for (uint32_t i = 0; i < upd.RootCount; i++) {
                        if (!memchr(upd.Roots[i], '\0', FSW_ES_MAX_PATH) || upd.Roots[i][0] != '/') {
                            valid = 0;
                            break;
                        }
                    }
                    if (valid) {
                        os_unfair_lock_lock(&g_policy_lock);
                        memcpy(&g_policy, &upd, sizeof(upd));
                        os_unfair_lock_unlock(&g_policy_lock);
                        if (apply_es_subscriptions(upd.SubscriptionMask) == 0) {
                            status = 0;
                        }
                    }
                }
                (void)send(ctl, &status, 1, 0);
                close(ctl);
            }
        });
    }
    return 0;
}

void fswatch_es_stop(void) {
    atomic_store(&g_running, false);
    if (g_client) {
        es_unsubscribe_all(g_client);
        es_delete_client(g_client);
        g_client = NULL;
    }
    if (g_client_fd >= 0) { close(g_client_fd); g_client_fd = -1; }
    if (g_listen_fd >= 0) { close(g_listen_fd); g_listen_fd = -1; }
    if (g_ctl_listen_fd >= 0) { close(g_ctl_listen_fd); g_ctl_listen_fd = -1; }
    if (g_socket_path[0]) unlink(g_socket_path);
    if (g_ctl_socket_path[0]) unlink(g_ctl_socket_path);
}

uint64_t fswatch_es_dropped_count(void) {
    return atomic_load(&g_dropped);
}
#endif
