#pragma once
#include <QString>

enum class LinuxHelperAvailability {
    Ready, InvalidPath, MissingHelper, MissingPolkit, UnreadableDns, OtherResolver, MissingResolvectl, ResolvedUnavailable
};

// The editor reads configuration only. Confirm the service on a worker before requesting authorization.
enum class LinuxDnsCheck { Configuration, Service };
LinuxHelperAvailability linuxNetworkHelperAvailability(LinuxDnsCheck check);
LinuxHelperAvailability linuxRoutingDnsAvailability(const QString &resolvConf, const QString &resolvectl, LinuxDnsCheck check);
QString linuxRoutingGuidance(LinuxHelperAvailability status);

// The helper executable pkexec may run: only the root-owned copy at the
// annotated system path qualifies. pkexec refuses programs it does not own and
// executes exactly the annotated path, so anything else — including a copy
// shipped inside an extracted archive — is empty.
QString linuxNetworkHelperExecutable();
