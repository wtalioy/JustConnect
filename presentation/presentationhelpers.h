#ifndef PRESENTATIONHELPERS_H
#define PRESENTATIONHELPERS_H

#include <QString>
#include <QStringList>
#include <QList>
#include <QDialog>
#include <functional>
#include "application/platformoperationresult.h"
#include "application/credentialstore.h"

class QWidget;
class QLineEdit;
class QAction;
class QAbstractButton;
class QDialogButtonBox;
class QBoxLayout;
class QLabel;
class QProgressBar;
class QPushButton;
class QTreeWidget;

namespace PresentationHelpers
{
class ContentDialog : public QDialog {
public:
    explicit ContentDialog(QWidget *parent);
    void fitHeight();

protected:
    void changeEvent(QEvent *event) override;
};

class PromptDialog : public ContentDialog {
    Q_OBJECT
public:
    enum class Tone { Information, Question, Warning, Critical, Update };
    PromptDialog(QWidget *parent,const QString &title,const QString &body,Tone tone,
        const QString &primaryText={},bool cancellable=false);
    void setContent(const QString &title,const QString &body,const QString &primaryText={});
    QString text() const;
    Tone tone() const { return promptTone; }
    QPushButton *primaryButton() const { return primary; }
    QPushButton *dismissButton() const { return dismiss; }
private:
    void fitContent();
    Tone promptTone;
    QLabel *heading;
    QLabel *bodyLabel;
    QPushButton *primary;
    QPushButton *dismiss = nullptr;
    QBoxLayout *buttons;
};

class UpdateProgressDialog : public ContentDialog {
    Q_OBJECT
public:
    explicit UpdateProgressDialog(QWidget *parent);
    void setDownloadProgress(int percentage);
    void prepareToInstall();
    void reject() override;

private:
    QLabel *heading;
    QLabel *description;
    QLabel *status;
    QProgressBar *progress;
};

QString credentialOperationMessage(CredentialStatus status);
QString maskedAccount(const QString &account);
QString platformOperationMessage(const PlatformOperationResult &result);
void showAboutDialog(QWidget *parent);
void activateWindow(QWidget *window);
void blendWindowTitleBar(QWidget &window);
bool actionPrompt(QWidget *parent,const QString &title,const QString &body,const QString &primaryText,
    PromptDialog::Tone tone=PromptDialog::Tone::Question);
void showMessage(QWidget *parent,const QString &title,const QString &body,
    PromptDialog::Tone tone=PromptDialog::Tone::Information);
QAction *passwordVisibilityAction(QLineEdit *field);
void setButtonIcon(QAbstractButton *button,const QString &path);
std::function<void(const QString &)> copyWithFeedback(QAbstractButton *button);
void setButtonStyleFlag(QAbstractButton *button,const char *property,bool enabled);
void setSubmitText(QDialogButtonBox *buttons,const QString &text);
void alignFormLabels(QWidget *page);
bool setTreeRows(QTreeWidget *tree,const QList<QStringList> &rows);
}

#endif // PRESENTATIONHELPERS_H
