#pragma once

#include "core/connectionoptions.h"
#include <QJsonObject>

namespace ClashExtension {
struct Export {
    QString extension;
    QJsonObject destinations;
    qsizetype ruleCount = 0;
    qsizetype skipped = 0;
    QString script() const;
};
Export prepare(const ConnectionOptions &options, const QString &connectionName, const QJsonObject &resources);
QString vergeGlobalScriptPath();
bool hasIntegration(const QString &path);
enum class ImportResult { Saved, Unavailable, Conflict, FileError };
ImportResult removeScript(const QString &path);
ImportResult importScript(const QString &path, const Export &prepared);
}
