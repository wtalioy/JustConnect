#pragma once

#include <QString>
#include <QStringList>

struct UpdatePackage;

namespace UpdateInstaller {
inline constexpr auto WorkerOption = "--install-staged-update";
inline constexpr auto FailedOption = "--update-install-failed";
inline constexpr auto InstalledOption = "--update-installed";
inline constexpr auto ResumeOption = "--update-reconnect";
inline bool isRestartOption(const QString &option) {
    return option==InstalledOption || option==ResumeOption;
}
QString assetSuffix();
bool launch(const UpdatePackage &package,const QString &path,bool reconnect);
int installAfterExit(const QStringList &arguments);
void removeStagedInstaller(const QString &path);
}
