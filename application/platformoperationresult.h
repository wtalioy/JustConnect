#pragma once
#include <QString>
#include <QMetaType>

struct PlatformOperationResult
{
    enum class Status { Success, Failed, Cancelled, PermissionDenied, Unsupported, TimedOut };
    Status status = Status::Success;
    QString detail;
    bool mayHaveChanged = false;
    bool offerBackgroundSettings = false;
    enum class DnsConflict { None, GlobalSearch, ActiveAdapter, UnknownAdapter };
    DnsConflict dnsConflict = DnsConflict::None;
    bool succeeded() const { return status == Status::Success; }
    const char *statusName() const {
        switch (status) {
        case Status::Success: return "success";
        case Status::Failed: return "failed";
        case Status::Cancelled: return "cancelled";
        case Status::PermissionDenied: return "permission_denied";
        case Status::Unsupported: return "unsupported";
        case Status::TimedOut: return "timed_out";
        }
        return "unknown";
    }
};
Q_DECLARE_METATYPE(PlatformOperationResult)
