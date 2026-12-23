#pragma once

#include <QString>
#include <QStringList>

struct UpdatePackage;

namespace UpdateInstaller {
inline constexpr auto WorkerOption = "--install-staged-update";
inline constexpr auto FailedOption = "--update-install-failed";
inline constexpr auto ReleaseUnavailable = "release-unavailable";
inline constexpr auto VerificationFailed = "verification-failed";
inline constexpr auto AuthorizationCancelled = "authorization-cancelled";
inline constexpr auto AuthorizationFailed = "authorization-failed";
inline constexpr auto InstallFailed = "install-failed";
inline constexpr auto InstalledOption = "--update-installed";
inline constexpr auto ResumeOption = "--update-reconnect";
inline bool isRestartOption(const QString &option) {
    return option==InstalledOption || option==ResumeOption;
}
QString assetSuffix();
bool launch(const UpdatePackage &package,const QString &path,bool reconnect);
int installAfterExit(const QStringList &arguments);
#ifndef Q_OS_WIN
// Empty on success. Only stable failure codes may cross the restart boundary.
QString installPackage(const UpdatePackage &package,const QString &path);
#endif
void removeStagedInstaller(const QString &path);
}
