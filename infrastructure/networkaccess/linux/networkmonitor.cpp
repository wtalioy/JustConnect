#include "infrastructure/networkaccess/linux/networkmonitor.h"
#include <QFileInfo>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>

namespace {
constexpr unsigned NetlinkGroups = RTMGRP_LINK
    | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE
    | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE;
constexpr int CoalesceMs = 250;
constexpr int FallbackMs = 2000;
}

LinuxNetworkMonitor::LinuxNetworkMonitor(int monitorFd, QObject *parent, const QStringList &resolverPaths)
    : QObject(parent), watchPaths(resolverPaths)
{
    coalesce.setSingleShot(true);
    coalesce.setInterval(CoalesceMs);
    connect(&coalesce, &QTimer::timeout, this, [this] {
        if (coalesce.isSingleShot()) rearmResolverWatch();
        emit networkChanged();
    });

    int fd = monitorFd;
    if (fd < 0) {
        fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (fd < 0) { fallback("socket", errno); return; }
        sockaddr_nl address{};
        address.nl_family = AF_NETLINK;
        address.nl_groups = NetlinkGroups;
        if (::bind(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
            const int error = errno;
            ::close(fd);
            fallback("bind", error); return;
        }
    }
    notifier.setSocket(fd);
    notifier.setEnabled(true);
    connect(&notifier, &QSocketNotifier::activated, this, &LinuxNetworkMonitor::drain);

    // Directory watches catch delayed replacement of a removed resolver file.
    if (watchPaths.isEmpty())
        watchPaths = {"/etc/resolv.conf", "/etc", "/run/systemd/resolve/resolv.conf",
                      "/run/systemd/resolve/stub-resolv.conf", "/run/systemd/resolve"};
    connect(&files, &QFileSystemWatcher::fileChanged, this, &LinuxNetworkMonitor::schedule);
    connect(&files, &QFileSystemWatcher::directoryChanged, this, [this] {
        // Replacing a symlink leaves the file watch attached to the old target.
        const auto watched = files.files();
        if (!watched.isEmpty()) files.removePaths(watched);
        schedule();
    });
    rearmResolverWatch();
}

LinuxNetworkMonitor::~LinuxNetworkMonitor()
{
    closeSocket();
}

void LinuxNetworkMonitor::closeSocket()
{
    if (notifier.isValid()) {
        const int fd = notifier.socket();
        notifier.setEnabled(false);
        notifier.setSocket(-1);
        ::close(fd);
    }
}

void LinuxNetworkMonitor::fallback(const char *stage, int error)
{
    closeSocket();
    if (error) qWarning("linux_network_monitor stage=%s errno=%d fallback_ms=%d", stage, error, FallbackMs);
    else qWarning("linux_network_monitor stage=%s fallback_ms=%d", stage, FallbackMs);
    coalesce.setSingleShot(false);
    coalesce.start(FallbackMs);
}

void LinuxNetworkMonitor::drain()
{
    // Bound work per activation so a busy route socket cannot starve the UI.
    char byte;
    for (int count = 0; count < 64; ++count) {
        const auto n = ::recv(notifier.socket(), &byte, 1, MSG_DONTWAIT | MSG_TRUNC);
        if (n > 0 || (n < 0 && errno == EINTR)) continue;
        if (n < 0 && (errno == EAGAIN || errno == ENOBUFS)) break;
        if (n == 0) return fallback("eof", 0);
        return fallback("receive", errno);
    }
    schedule();
}

void LinuxNetworkMonitor::schedule()
{
    // Anchor the delay to the first event, even during continuous route changes.
    if (!coalesce.isActive()) coalesce.start();
}

void LinuxNetworkMonitor::rearmResolverWatch()
{
    const auto watched = files.files() + files.directories();
    for (const auto &path : watchPaths)
        if (!watched.contains(path) && QFileInfo::exists(path) && !files.addPath(path) && QFileInfo::exists(path))
            return fallback("resolver_watch", 0);
}
