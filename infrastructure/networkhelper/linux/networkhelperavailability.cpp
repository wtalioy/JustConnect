#include "infrastructure/networkhelper/linux/networkhelperavailability.h"
#include "infrastructure/dns/linux/dnssnapshot.h"
#include "infrastructure/networkhelper/linux/networkhelperpaths.h"
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>

namespace {
// Directories whose contents only root can place or replace: a helper inside
// one of them cannot be swapped by an unprivileged archive extraction. The
// polkit action authorizes exactly the annotated path, so this list keeps the
// annotation itself pointed at a system location.
bool protectedSystemPath(const QString &path)
{
    return path.startsWith(QStringLiteral("/usr/local/libexec/"))
        || path.startsWith(QStringLiteral("/usr/libexec/"))
        || path.startsWith(QStringLiteral("/usr/local/lib/"))
        || path.startsWith(QStringLiteral("/usr/lib/"))
        || path.startsWith(QStringLiteral("/usr/sbin/"));
}

bool executableByPkexec(const QFileInfo &info)
{
    const auto protectedEntry = [](const QFileInfo &entry) {
        return !entry.isSymLink() && entry.ownerId() == 0
            && !(entry.permissions() & (QFile::WriteGroup | QFile::WriteOther));
    };
    if (!info.isFile() || !info.isExecutable() || !protectedEntry(info)) return false;
    for (auto parent = info.absoluteDir(); ;) {
        if (!protectedEntry(QFileInfo(parent.absolutePath()))) return false;
        if (parent.isRoot()) return true;
        if (!parent.cdUp()) return false;
    }
}
}

QString linuxNetworkHelperExecutable()
{
    // Only the root-owned copy at the annotated system path may be elevated:
    // pkexec executes exactly that path, and a helper inside an extracted
    // archive keeps the extractor's ownership, so no portable copy is tried.
    const QFileInfo installed{QLatin1String(JustConnectNetworkHelperPath)};
    if (!protectedSystemPath(installed.absoluteFilePath())) return {};
    if (executableByPkexec(installed)) return installed.absoluteFilePath();
    return {};
}

LinuxHelperAvailability linuxRoutingDnsAvailability(const QString &resolvConf, const QString &resolvectl, LinuxDnsCheck check)
{
    using State = LinuxHelperAvailability;
    const auto stub = linuxDnsUsesResolvedStub(resolvConf);
    if (!stub) return State::UnreadableDns;
    if (!*stub) return State::OtherResolver;
    if (resolvectl.isEmpty()) return State::MissingResolvectl;
    if (check==LinuxDnsCheck::Service && !readResolvedPerLink(resolvectl)) return State::ResolvedUnavailable;
    return State::Ready;
}

LinuxHelperAvailability linuxNetworkHelperAvailability(LinuxDnsCheck check)
{
    using State = LinuxHelperAvailability;
    if (!protectedSystemPath(QLatin1String(JustConnectNetworkHelperPath))) return State::InvalidPath;
    if (linuxNetworkHelperExecutable().isEmpty()) return State::MissingHelper;
    if (QStandardPaths::findExecutable(QStringLiteral("pkexec")).isEmpty()) return State::MissingPolkit;
    return linuxRoutingDnsAvailability(QStringLiteral("/etc/resolv.conf"), QStandardPaths::findExecutable(QStringLiteral("resolvectl")), check);
}

QString linuxRoutingGuidance(LinuxHelperAvailability status)
{
    using State = LinuxHelperAvailability;
    switch (status) {
    case State::Ready:
        return {};
    case State::InvalidPath:
        return QCoreApplication::translate("LinuxNetworkAvailability",
            "The network helper must be installed in a protected system directory. Reinstall JustConnect with a system prefix such as /usr/local.");
    case State::MissingHelper:
        return QCoreApplication::translate("LinuxNetworkAvailability",
            "The network helper is not installed as a root-owned executable at %1. Reinstall the system package or run setup-network-helper.sh from the portable package.")
            .arg(QLatin1String(JustConnectNetworkHelperPath));
    case State::MissingPolkit:
        return QCoreApplication::translate("LinuxNetworkAvailability",
            "Install polkit with your package manager. Automatic routing needs pkexec to request administrator access.");
    case State::UnreadableDns:
        return QCoreApplication::translate("LinuxNetworkAvailability",
            "Could not read /etc/resolv.conf. Check its permissions and your system DNS configuration.");
    case State::OtherResolver:
        return QCoreApplication::translate("LinuxNetworkAvailability",
            "Automatic routing requires the systemd-resolved stub at 127.0.0.53. Check which service manages DNS before changing any settings.");
    case State::MissingResolvectl:
        return QCoreApplication::translate("LinuxNetworkAvailability",
            "The DNS stub is configured, but resolvectl is missing. Check your systemd-resolved installation.");
    case State::ResolvedUnavailable:
        return QCoreApplication::translate("LinuxNetworkAvailability",
            "Could not confirm that systemd-resolved is running. Check resolvectl status before retrying.");
    }
    return {};
}
