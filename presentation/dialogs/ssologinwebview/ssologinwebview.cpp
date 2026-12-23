#include "presentation/browser/origin.h"
#include "ssologinwebview.h"
#include "ui_ssologinwebview.h"
#include "corelib/abi/constants.h"

#include <QDialogButtonBox>
#include <QEvent>
#include <QIcon>
#include <QShortcut>
#include <QLineEdit>
#include <QPushButton>
#include <QToolButton>
#include "presentation/browser/signinbrowser.h"
#include <QUrl>
#include <QUrlQuery>
#include <QHostAddress>

namespace {
bool authCallbackPath(const QString &path) {return path=="/passport/v1/auth/cas" || path=="/passport/v1/auth/httpsOauth2";}


}

SsoLoginWebView::SsoLoginWebView(QWidget *parent,const QUrl &callback,const TlsOptions &policy)
    : QDialog(parent)
    , ui(new Ui::SsoLoginWebView)
    , callbackUrl(callback)
    , tls(policy)
{
    ui->setupUi(this);
    ui->dialogButtonBox->button(QDialogButtonBox::Cancel)->setAutoDefault(false);
    ui->backButton->setIcon(QIcon(":/resource/arrow-left.svg"));
    ui->forwardButton->setIcon(QIcon(":/resource/arrow-right.svg"));
    ui->reloadButton->setIcon(QIcon(":/resource/refresh.svg"));
    for (auto *button:{ui->backButton,ui->forwardButton,ui->reloadButton}) button->setIconSize(QSize(16,16));
    browser=new SignInBrowser(ui->browserHost,callbackUrl,tls,[this](const QUrl &url,bool mainFrame) {
        if (!mainFrame && (url==QUrl("about:blank") || url==QUrl("about:srcdoc"))) return true;
        if (!isAllowedUrl(url)) {if (mainFrame) showNavigationError();return false;}
        if (!BrowserOrigin::sameEndpoint(url,callbackUrl)) return true;
        if (mainFrame && isCallbackUrl(url)) {
            if (!loginCompletedEmitted) {
                loginCompletedEmitted=true;emit loginCompleted(QString::fromLatin1(url.toEncoded()));
            }
            accept();
        } else if (mainFrame) showNavigationError();
        return false;
    });
    ui->browserLayout->addWidget(browser);
    connect(new QShortcut(QKeySequence::Back,this),&QShortcut::activated,browser,&SignInBrowser::back);
    connect(new QShortcut(QKeySequence::Forward,this),&QShortcut::activated,browser,&SignInBrowser::forward);
    connect(new QShortcut(QKeySequence::Refresh,this),&QShortcut::activated,browser,&SignInBrowser::reload);
    connect(new QShortcut(QKeySequence(QKeyCombination(Qt::ControlModifier,Qt::Key_L)),this),&QShortcut::activated,this,[this] {
        ui->addressLineEdit->setFocus();ui->addressLineEdit->selectAll();
    });

    setAttribute(Qt::WA_DeleteOnClose);
    setModal(true);

    ui->tlsWarningLabel->setVisible(!tls.verify);
    setupConnections();
    connect(browser,&SignInBrowser::certificateRejected,this,[this] {
        showNavigationError(NavigationFailure::Certificate);
    });
    connect(browser,&SignInBrowser::initializationFailed,this,[this] {
        showNavigationError(NavigationFailure::Runtime);
    });
    connect(browser,&SignInBrowser::loadStarted,this,[this] {
        if (failure==NavigationFailure::Load) { failure=NavigationFailure::None;updateWarning(); }
    });
    connect(browser,&SignInBrowser::loadFinished,this,[this](bool success) {
        if (loginCompletedEmitted || !isVisible()) return;
        if (success) {
            failure=NavigationFailure::None;
            updateWarning();
            emit diagnostic("sign_in_page_loaded");
        } else if (failure==NavigationFailure::None) showNavigationError(NavigationFailure::Load);
    });
    connect(browser,&SignInBrowser::addressFocusRequested,this,[this] {
        ui->addressLineEdit->setFocus();ui->addressLineEdit->selectAll();
    });
}

SsoLoginWebView::~SsoLoginWebView()
{
    delete browser;
    delete ui;
}

void SsoLoginWebView::setupConnections()
{
    connect(ui->backButton, &QToolButton::clicked, browser, &SignInBrowser::back);
    connect(ui->forwardButton, &QToolButton::clicked, browser, &SignInBrowser::forward);
    connect(ui->reloadButton, &QToolButton::clicked, browser, &SignInBrowser::reload);
    connect(ui->addressLineEdit, &QLineEdit::returnPressed, this, [&]()
    {
        setInitialUrl(QUrl::fromUserInput(ui->addressLineEdit->text()));
    });

    connect(browser, &SignInBrowser::urlChanged, this, [&](const QUrl &url)
    {
        ui->addressLineEdit->setText(url.toString());
    });

}

void SsoLoginWebView::showNavigationError(NavigationFailure reason)
{
    failure=reason;
    updateWarning();
    switch (reason) {
    case NavigationFailure::Address: emit diagnostic("sign_in_address_rejected"); break;
    case NavigationFailure::Certificate: emit diagnostic("sign_in_certificate_rejected"); break;
    case NavigationFailure::Load: emit diagnostic("sign_in_page_failed"); break;
    case NavigationFailure::Runtime: emit diagnostic("sign_in_browser_unavailable"); break;
    case NavigationFailure::None: break;
    }
}

void SsoLoginWebView::setInitialUrl(const QUrl &url)
{
    ui->addressLineEdit->setText(url.toString());
    if (!isAllowedUrl(url)) {showNavigationError();return;}
    failure=NavigationFailure::None;updateWarning();
    browser->load(url);
}

bool SsoLoginWebView::isAllowedUrl(const QUrl &url) const
{
    const auto path=callbackUrl.path(QUrl::FullyEncoded);
    if (!callbackUrl.isValid() || callbackUrl.host().isEmpty() || callbackUrl.authority().contains('@') || callbackUrl.port(443)==0
        || callbackUrl.hasFragment() || callbackUrl.hasQuery()
        || !authCallbackPath(path)) return false;
    const bool localGateway=callbackUrl.scheme()=="http" && QHostAddress(callbackUrl.host()).isLoopback();
    if (callbackUrl.scheme()!="https" && !localGateway) return false;
    if (!url.isValid() || url.host().isEmpty() || url.authority().contains('@') || url.port(443)==0) return false;
    if (!tls.verify && BrowserOrigin::escapesCertificateScope(url,callbackUrl)) return false;
    if (authCallbackPath(url.path(QUrl::FullyEncoded)) && !BrowserOrigin::sameEndpoint(url,callbackUrl)) return false;
    return url.scheme()=="https" || (localGateway && BrowserOrigin::same(url,callbackUrl));
}

bool SsoLoginWebView::isCallbackUrl(const QUrl &url) const
{
    if (url.toEncoded().size()>JC_MAX_URL || !isAllowedUrl(url) || !BrowserOrigin::sameEndpoint(url,callbackUrl) || url.hasFragment() || url.query(QUrl::FullyEncoded).contains(';')) return false;
    const auto token=callbackUrl.path()=="/passport/v1/auth/cas" ? QString("ticket") : QString("code");
    int count=0;
    for (const auto &item:QUrlQuery(url).queryItems(QUrl::FullyDecoded)) {
        if (item.first!=token) continue;
        if (item.second.trimmed().isEmpty() || item.second.contains(QChar(0)) || item.second.contains('\r') || item.second.contains('\n')) return false;
        ++count;
    }
    return count==1;
}

void SsoLoginWebView::updateWarning()
{
    QString message;
    switch (failure) {
    case NavigationFailure::None: break;
    case NavigationFailure::Address:
        message=tr("This sign-in address or callback is not allowed. Check your server and sign-in method.");
        break;
    case NavigationFailure::Certificate:
        message=tr("The sign-in page certificate is not trusted. Check the server, system time and campus CA.");
        break;
    case NavigationFailure::Runtime:
#ifdef Q_OS_WIN
        message=tr("The sign-in browser could not start. Install or update Microsoft Edge WebView2 Runtime and reopen JustConnect.");
#elif defined(Q_OS_MACOS)
        message=tr("The macOS sign-in browser (WKWebView) could not start. Reopen JustConnect and check for macOS updates.");
#else
        message=tr("The sign-in browser could not start. Check that WebKitGTK 4.1 is installed and reopen JustConnect in a desktop session.");
#endif
        break;
    case NavigationFailure::Load:
        message=tr("The sign-in page could not load. Check your connection and reload the page.");
        break;
    }
    ui->navigationWarningLabel->setText(message);
    ui->navigationWarningLabel->setVisible(!message.isEmpty());
}
void SsoLoginWebView::changeEvent(QEvent *event)
{
    QDialog::changeEvent(event);
    if (event->type()!=QEvent::LanguageChange) return;
    ui->retranslateUi(this);updateWarning();
}
