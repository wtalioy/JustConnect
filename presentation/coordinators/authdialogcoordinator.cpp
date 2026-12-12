#include "authdialogcoordinator.h"
#include "presentation/widgets/localizedwidget.h"
#include "presentation/presentationhelpers.h"

#include "presentation/widgets/alignedcheckbox.h"
#include <QDialog>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

#include "presentation/dialogs/graphcaptchawindow/graphcaptchawindow.h"
#include "presentation/dialogs/loginwindow/loginwindow.h"
#include "presentation/dialogs/ssologinwebview/ssologinwebview.h"
#include "application/coreengine.h"
#include "corelib/abi/constants.h"
#include <QSignalBlocker>

using PresentationHelpers::PromptDialog;

namespace {
void spaceForm(QVBoxLayout *layout) {layout->setContentsMargins(24,24,24,24);layout->setSpacing(12);layout->parentWidget()->setMinimumWidth(320);}
}

AuthDialogCoordinator::AuthDialogCoordinator(
    QWidget *parentWidget,
    QObject *parent
)
    : QObject(parent),
      parentWidget(parentWidget)
{
}

void AuthDialogCoordinator::requestLogin(
    const QString &username,
    const QString &password
)
{
    if (loginWindow != nullptr)
    {
        PresentationHelpers::activateWindow(parentWidget);PresentationHelpers::activateWindow(loginWindow);
        return;
    }

    loginWindow = new LoginWindow(parentWidget);
    loginWindow->setDetail(username, password);
    const QPointer<LoginWindow> dialog=loginWindow;
    connect(dialog,&LoginWindow::login,this,[this,dialog](const QString &username,const QString &password,bool save) {
        if (dialog && loginWindow==dialog) emit loginSubmitted(username,password,save);
    });
    connect(dialog,&QDialog::finished,this,[this,dialog](int result) {
        if (loginWindow!=dialog) return;
        loginWindow=nullptr;
        if (result==QDialog::Rejected) emit credentialInputCancelled();
    });
    PresentationHelpers::activateWindow(parentWidget);PresentationHelpers::activateWindow(loginWindow);
}

void AuthDialogCoordinator::requestPhoneNumber(
    const QString &countryCode,
    const QString &phoneNumber
)
{
    if (phoneNumberDialog != nullptr)
    {
        PresentationHelpers::activateWindow(parentWidget);PresentationHelpers::activateWindow(phoneNumberDialog);
        return;
    }

    auto *dialog = new LocalizedWidget<QDialog>(parentWidget);
    phoneNumberDialog = dialog;
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowModality(Qt::WindowModal);

    auto *layout = new QVBoxLayout(dialog);
    spaceForm(layout);
    auto *phoneLabel=new QLabel(dialog);phoneLabel->setWordWrap(true);layout->addWidget(phoneLabel);

    auto *phoneLayout = new QHBoxLayout;
    phoneLayout->addWidget(new QLabel("+", dialog));
    auto *countryCodeEdit = new QLineEdit(countryCode, dialog);
    countryCodeEdit->setObjectName("countryCodeLineEdit");
    countryCodeEdit->setMaximumWidth(88);
    phoneLayout->addWidget(countryCodeEdit);
    phoneLayout->addWidget(new QLabel("-", dialog));
    auto *phoneNumberEdit = new QLineEdit(phoneNumber, dialog);
    phoneNumberEdit->setObjectName("phoneNumberLineEdit");
    phoneLayout->addWidget(phoneNumberEdit);
    layout->addLayout(phoneLayout);

    auto *saveCheckBox = new AlignedCheckBox(dialog);
    phoneLabel->setBuddy(phoneNumberEdit);
    dialog->setTranslation([dialog,phoneLabel,countryCodeEdit,phoneNumberEdit,saveCheckBox] {
        dialog->setWindowTitle(tr("SMS verification"));phoneLabel->setText(tr("Phone number"));
        countryCodeEdit->setAccessibleName(tr("Country code"));
        countryCodeEdit->setPlaceholderText(tr("Country"));phoneNumberEdit->setPlaceholderText(tr("Phone number"));
        saveCheckBox->setText(tr("Remember phone number"));
    });
    layout->addWidget(saveCheckBox);

    auto *buttonBox = new LocalizedButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,dialog);
    buttonBox->setTranslation([buttonBox]{PresentationHelpers::setSubmitText(buttonBox,tr("Continue"));});
    auto *submit=buttonBox->button(QDialogButtonBox::Ok);
    const auto validate=[submit,countryCodeEdit,phoneNumberEdit] {
        submit->setEnabled(!countryCodeEdit->text().trimmed().isEmpty() && !phoneNumberEdit->text().trimmed().isEmpty());
    };
    connect(countryCodeEdit,&QLineEdit::textChanged,dialog,validate);
    connect(phoneNumberEdit,&QLineEdit::textChanged,dialog,validate);
    validate();
    connect(buttonBox,&QDialogButtonBox::accepted,this,[this,dialog,submit,countryCodeEdit,phoneNumberEdit,saveCheckBox] {
        if (phoneNumberDialog!=dialog || !submit->isEnabled()) return;
        emit phoneNumberSubmitted(countryCodeEdit->text().trimmed(),phoneNumberEdit->text().trimmed(),saveCheckBox->isChecked());
        dialog->accept();
    });
    connect(dialog,&QDialog::finished,this,[this,dialog](int result) {
        if (phoneNumberDialog!=dialog) return;
        phoneNumberDialog=nullptr;
        if (result==QDialog::Rejected) emit credentialInputCancelled();
    });
    connect(buttonBox, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
    layout->addWidget(buttonBox);

    (countryCode.trimmed().isEmpty() ? countryCodeEdit : phoneNumberEdit)->setFocus();
    dialog->resize(400,dialog->sizeHint().height());
    PresentationHelpers::activateWindow(parentWidget);PresentationHelpers::activateWindow(dialog);
}

void AuthDialogCoordinator::closeCredentialPrompts()
{
    const auto login=loginWindow;loginWindow=nullptr;
    const auto phone=phoneNumberDialog;phoneNumberDialog=nullptr;
    if (login) {const QSignalBlocker blocker(login);login->close();}
    if (phone) {const QSignalBlocker blocker(phone);phone->close();}
}

void AuthDialogCoordinator::closeAuthentication()
{
    if (!challengeDialog) return;
    const QSignalBlocker blocker(challengeDialog);
    challengeDialog->close();
    challengeDialog = nullptr;
}

void AuthDialogCoordinator::requestAuthentication(const QJsonObject &request, const QUrl &callbackServer,const TlsOptions &tls)
{
    closeAuthentication();
    const auto challenge = request["challenge"].toObject();
    const auto kind = challenge["kind"].toString();
    const auto submit = [this, request](const QJsonObject &fields) {
        emit responseSubmitted(CoreEngine::responseFor(request, fields));
    };
    QDialog *dialog = nullptr;
    SsoLoginWebView *signIn = nullptr;
    if (kind == "click_captcha" || kind == "text_captcha") {
        auto *captcha = new GraphCaptchaWindow(parentWidget);
        captcha->setGraph(QByteArray::fromBase64(challenge["image"].toString().toUtf8()), kind == "text_captcha");
        connect(captcha, &GraphCaptchaWindow::finishCaptcha, this, [submit](QJsonObject fields) {
            fields["action"] = "submit";
            submit(fields);
        });
        dialog = captcha;
    } else if (kind == "cas" || kind == "oauth2") {
        auto callback=callbackServer;
        callback.setPath(kind=="cas" ? "/passport/v1/auth/cas" : "/passport/v1/auth/httpsOauth2");
        callback.setQuery(QString());callback.setFragment(QString());
        signIn = new SsoLoginWebView(parentWidget,callback,tls);
        connect(signIn, &SsoLoginWebView::diagnostic, this, [this,signIn](const QString &code) {
            if (challengeDialog==signIn && signIn->isVisible()) emit browserDiagnostic(code);
        });
        connect(signIn, &SsoLoginWebView::loginCompleted, this, [this,signIn,submit](const QString &url) {
            if (challengeDialog==signIn && !url.isEmpty()) submit({{"action", "submit"}, {"callback_url", url}});
        });
        dialog = signIn;
    } else if (kind == "trusted_device") {
        auto *input=new LocalizedWidget<PromptDialog>(parentWidget,QString{},QString{},PromptDialog::Tone::Question,QString{},true);
        dialog=input;
        input->setTranslation([input] {
            input->setContent(tr("Trust this device?"),tr("The server wants to remember this device as trusted. Allow it?"),tr("Trust device"));
        });
        connect(dialog, &QDialog::accepted, this, [submit] { submit({{"action", "confirm"}}); });
    } else if (kind == "sms" || kind == "totp" || kind == "radius") {
        auto *input=new LocalizedWidget<QDialog>(parentWidget);dialog=input;
        auto *layout = new QVBoxLayout(dialog);
        spaceForm(layout);
        auto *prompt=new QLabel(dialog);layout->addWidget(prompt);
        auto *code = new QLineEdit(dialog);
        code->setObjectName("authCodeEdit");
        layout->addWidget(code);
        auto *skip = new AlignedCheckBox(dialog);
        prompt->setBuddy(code);
        skip->setObjectName("skipSecondaryAuthCheckBox");
        const bool canSkip = challenge["can_skip_secondary_auth"].toBool();
        skip->setVisible(canSkip);
        layout->addWidget(skip);
        auto *buttons = new LocalizedButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, dialog);
        buttons->setTranslation([buttons]{PresentationHelpers::setSubmitText(buttons,tr("Verify"));});
        auto *ok = buttons->button(QDialogButtonBox::Ok);
        layout->addWidget(buttons);
        const auto submittedCode = [code,kind] {
            // RADIUS can accept a passphrase with significant spaces.
            return kind=="radius" ? code->text() : code->text().trimmed();
        };
        const auto validate = [prompt,code,skip,ok,canSkip,submittedCode] {
            const auto value = submittedCode();
            const bool tooLong = value.toUtf8().size() > JC_MAX_AUTH_CODE;
            const bool required = !canSkip || !skip->isChecked();
            ok->setEnabled(!tooLong && (!required || !value.trimmed().isEmpty()));
            prompt->setText(tooLong ? tr("Verification code is too long") : tr("Verification code"));
            code->setPlaceholderText(required ? tr("Enter the code to continue") : tr("Optional"));
            code->setAccessibleDescription(tooLong ? prompt->text() : code->placeholderText());
        };
        connect(code,&QLineEdit::textChanged,dialog,validate);
        connect(skip,&QCheckBox::toggled,dialog,validate);
        input->setTranslation([input,skip,kind,validate] {
            input->setWindowTitle(kind=="sms"?tr("SMS code"):kind=="totp"?tr("Authenticator code"):tr("RADIUS passcode"));
            skip->setText(tr("Skip future verification"));
            validate();
        });
        connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        connect(dialog, &QDialog::accepted, this, [submit, submittedCode, skip, canSkip, ok] {
            if (ok->isEnabled()) submit({{"action", "submit"}, {"code", submittedCode()},
                {"skip_secondary_auth", canSkip && skip->isChecked()}});
        });
        input->resize(400,input->sizeHint().height());
    } else {
        submit({{"action", "cancel"}});
        return;
    }
    challengeDialog = dialog;
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->setWindowModality(Qt::WindowModal);
    connect(dialog, &QDialog::rejected, this, [submit] { submit({{"action", "cancel"}}); });
    PresentationHelpers::activateWindow(parentWidget);PresentationHelpers::activateWindow(dialog);
    if (signIn) signIn->setInitialUrl(QUrl(challenge["login_url"].toString()));
}
