#ifndef UPDATECHECKER_H
#define UPDATECHECKER_H

#include <QObject>
#include <QString>
#include <memory>

#include <optional>
#include "updatepackage.h"

class QJsonObject;
class QNetworkAccessManager;
class QNetworkReply;

struct VersionInfo
{
    enum class UpdateState { Checking, Disabled, Failed, Ready };
    QString uiVersion;
    QString uiLatest;
    UpdateState updateState=UpdateState::Disabled;
};

class UpdateChecker : public QObject
{
    Q_OBJECT

public:
    enum class CheckMode { Automatic, Manual };
    enum class CheckResult { UpdateAvailable, InstallableUpdate, UpToDate, ReleaseInfo, Failed };

    explicit UpdateChecker(QObject *parent = nullptr);
    ~UpdateChecker() override;

    const VersionInfo &versionInfo() const;
    void check(CheckMode mode = CheckMode::Automatic);
    bool canInstall() const;
    void download();
    void cancelDownload();
    bool hasStagedUpdate() const;
    bool launchStagedUpdate(bool reconnect);

    static std::optional<QString> parseReleaseVersion(const QJsonObject &release);
    static CheckResult compareVersions(const QString &currentVersion, const QString &latestVersion);

signals:
    void versionInfoChanged(const VersionInfo &versionInfo);
    void checkFinished(CheckResult result, CheckMode mode, const QString &latestVersion);
    void updateProgress(qint64 received,qint64 total);
    void updateDownloaded();
    void updateDownloadFailed();

private:
    void handleUiReply(QNetworkReply *reply);
    void writeUpdateData();
    void finishDownload();

    struct Download;
    VersionInfo versions;
    CheckMode checkMode = CheckMode::Automatic;
    QNetworkAccessManager *uiNetworkManager = nullptr;
    std::optional<UpdatePackage> package;
    std::unique_ptr<Download> update;
};

#endif // UPDATECHECKER_H
