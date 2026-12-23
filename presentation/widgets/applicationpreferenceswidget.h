#pragma once
#include <QWidget>
#include <QFutureWatcher>
#include <optional>
#include "application/platformoperationresult.h"
class QComboBox;
class QCheckBox;
class QLabel;
class QPushButton;
class QGroupBox;

class ApplicationPreferencesWidget final : public QWidget {
    Q_OBJECT
public:
    explicit ApplicationPreferencesWidget(QWidget *parent);
    bool isSavingStartup() const { return pendingAutoStart.has_value(); }
signals:
    void startupSaveStarted();
    void startupSaveFinished();
protected:
    void resizeEvent(QResizeEvent *event) override;
    void changeEvent(QEvent *event) override;
private:
    void retranslate();
    void fitChoices();
    void savePreferences();
    void showSaveResult(bool saved);
    void showInstance(bool automatic);
    QComboBox *language,*behavior;
    QCheckBox *autoStart,*silentStart,*checkUpdates;
    QLabel *languageLabel,*behaviorLabel,*hint,*error;
    QPushButton *controller;
    QGroupBox *behaviorGroup,*startupGroup,*clashGroup;
    int fullChoiceWidth=0;
    const char *errorText=nullptr;
    PlatformOperationResult operationError;
    std::optional<bool> pendingAutoStart;
    QFutureWatcher<PlatformOperationResult> startupOperation;
};
