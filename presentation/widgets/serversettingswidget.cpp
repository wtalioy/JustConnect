#include "serversettingswidget.h"
#include <QEvent>
#include "presentation/widgets/alignedcheckbox.h"
#include <QPlainTextEdit>
#include <QComboBox>
#include <QLabel>
#include <QFormLayout>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QSet>
#include <QSettings>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QStyle>
#include <QTextBlock>
#include <QVBoxLayout>
#include "application/defaultsettings.h"
#include "core/connectionoptions.h"
#if defined(Q_OS_LINUX)
#include "infrastructure/networkhelper/linux/networkhelperavailability.h"
#endif

ServerSettingsWidget::ServerSettingsWidget(QFormLayout *endpointForm, QWidget *parent)
    : QWidget(parent) {
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0,0,0,0);
    layout->setSpacing(12);
    const auto addTextSection=[&](QLabel *label,QPlainTextEdit *editor,QLabel *help=nullptr,QPushButton *action=nullptr) {
        auto *section=new QVBoxLayout;
        section->setContentsMargins(0,0,0,0);
        section->setSpacing(8);
        label->setMinimumHeight(28);
        label->setBuddy(editor);
        editor->setMaximumHeight(112);
        if (action) {
            auto *header=new QHBoxLayout;
            header->addWidget(label,1);
            header->addWidget(action);
            section->addLayout(header);
        } else section->addWidget(label);
        section->addWidget(editor);
        if (help) {
            help->setWordWrap(true);
            help->setProperty("secondary",true);
            section->addWidget(help);
        }
        layout->addLayout(section);
    };
    form = new QFormLayout;
    form->setRowWrapPolicy(QFormLayout::WrapLongRows);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    form->setContentsMargins(0,0,0,0);
    form->setHorizontalSpacing(12);
    form->setVerticalSpacing(8);
    form->setLabelAlignment(Qt::AlignLeft|Qt::AlignVCenter);
    const auto labelFor=[](QWidget *field) {
        auto *label=new QLabel(field->parentWidget());label->setBuddy(field);
        label->setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Expanding);
        field->ensurePolished();
        label->setMinimumHeight(qBound(field->minimumHeight(), field->sizeHint().height(), field->maximumHeight()));
        return label;
    };
    address = new QLineEdit(endpointForm->parentWidget());
    address->setObjectName("serverAddressLineEdit");
    address->setPlaceholderText("vpn.example.edu.cn");
    port = new QSpinBox(endpointForm->parentWidget());
    port->setObjectName("serverPortSpinBox");
    port->setRange(1,65535); port->setValue(443);
    addressLabel=labelFor(address);
    portLabel=labelFor(port);
    auto *endpoint=new QHBoxLayout;
    endpoint->setSpacing(8);
    endpoint->addWidget(address,1);
    endpoint->addSpacing(8);
    endpoint->addWidget(portLabel);
    endpoint->addWidget(port);
    endpointForm->insertRow(0,addressLabel,endpoint);

    routingMode=new QComboBox(this);
    routingMode->setObjectName("routingModeComboBox");
    routingMode->addItem(QString{},QString::fromLatin1(DefaultSettings::AutomaticMode));
    routingMode->addItem(QString{},QString::fromLatin1(DefaultSettings::LocalProxyMode));
    socksPort=new QSpinBox(this);
    socksPort->setObjectName("localSocksPortSpinBox");
    socksPort->setRange(0,65535);
    socksPort->setValue(DefaultSettings::DefaultSocksPort);
    httpPort=new QSpinBox(this);
    httpPort->setObjectName("localHttpPortSpinBox");
    httpPort->setRange(0,65535);
    httpPort->setValue(DefaultSettings::DefaultHTTPPort);
    clashHelp=new QLabel(this);
    routingHelp=new QLabel(this);
    routingHelp->setObjectName("routingModeHelp");
    routingHelp->setWordWrap(true);
    routingHelp->setProperty("secondary",true);
    connect(routingMode,&QComboBox::currentIndexChanged,this,&ServerSettingsWidget::updateRoutingFields);
    for(auto *field:QList<QWidget *>{routingMode,socksPort,httpPort}) {
        form->addRow(labelFor(field),field);
        if (field==routingMode) form->addRow(routingHelp);
    }
    layout->addLayout(form);
    routingWarning=new QLabel(this);
    routingWarning->setObjectName("routingModeWarningLabel");
    routingWarning->setWordWrap(true);
    routingWarning->setProperty("warning",true);
    routingWarning->hide();
    layout->addWidget(routingWarning);
    clashTargetsLabel=new QLabel(this);
    clashTargets=new QPlainTextEdit(this);
    clashTargets->setObjectName("clashTargetsEdit");
    addTextSection(clashTargetsLabel,clashTargets,clashHelp);
    layout->addSpacing(8);

    verify=new AlignedCheckBox(this);
    verify->setObjectName("tlsVerifyCheckBox"); verify->setChecked(TlsOptions{}.verify);
    warning=new QLabel(this);
    warning->setObjectName("tlsWarningLabel"); warning->setWordWrap(true); warning->hide();
    warning->setProperty("warning",true);
    allowUnverifiedNodes=new AlignedCheckBox(this);
    allowUnverifiedNodes->setObjectName("allowUnverifiedNodesCheckBox");
    nodeWarning=new QLabel(this);
    nodeWarning->setObjectName("nodeTlsWarningLabel"); nodeWarning->setWordWrap(true); nodeWarning->hide();
    nodeWarning->setProperty("warning",true);
    auto *tlsOptions=new QVBoxLayout;
    tlsOptions->setContentsMargins(0,0,0,0);tlsOptions->setSpacing(4);
    tlsOptions->addWidget(verify); tlsOptions->addWidget(warning);
    tlsOptions->addWidget(allowUnverifiedNodes); tlsOptions->addWidget(nodeWarning);
    layout->addLayout(tlsOptions);
    caLabel=new QLabel(this);caLabel->setObjectName("serverCaLabel");
    caPem=new QPlainTextEdit(this);caPem->setObjectName("tlsCaPemEdit");
    addTextSection(caLabel,caPem);
    layout->addSpacing(8);
    domainDnsRules=new QPlainTextEdit(this);
    domainDnsRules->setObjectName("domainDnsRulesEdit");
    domainDnsRules->setPlaceholderText("host.example.edu\nother.example.edu 192.0.2.53");
    rulesHelp=new QLabel(this);
    rulesHelp->setObjectName("domainDnsHelp");
    domainDnsLabel=new QLabel(this);
    presetDomains=new QPushButton(this);
    presetDomains->setObjectName("presetDomainsButton");
    presetDomains->setAutoDefault(false);
    auto *menu=new QMenu(presetDomains);
    presetDomains->setMenu(menu);
    const auto updatePreset=[this] {
        presetDomains->setVisible(DefaultSettings::matchesBuiltInServer(serverAddress())
            && serverPort()==DefaultSettings::builtInConnection().value("JustConnect/ServerPort").toInt());
    };
    connect(address,&QLineEdit::textChanged,this,updatePreset);
    connect(port,&QSpinBox::valueChanged,this,updatePreset);
    updatePreset();
    connect(menu,&QMenu::aboutToShow,this,[this,menu] {
        menu->clear();
        const auto domain=[](const QString &line) {
            auto host=line.simplified().section(' ',0,0).toLower();
            if (host.endsWith('.')) host.chop(1);
            return host;
        };
        QSet<QString> existing;
        for (auto block=domainDnsRules->document()->begin();block.isValid();block=block.next())
            existing.insert(domain(block.text()));
        const auto rules=DefaultSettings::builtInConnection().value(DefaultSettings::DomainDnsRules).toString();
        for (const auto &rule:rules.split('\n',Qt::SkipEmptyParts)) {
            const bool present=existing.contains(domain(rule));
            auto *item=menu->addAction(rule,this,[this,rule] {
                auto cursor=domainDnsRules->textCursor();
                cursor.movePosition(QTextCursor::End);
                cursor.insertText(cursor.atBlockStart() ? rule : "\n"+rule);
                domainDnsRules->setTextCursor(cursor);
                domainDnsRules->setFocus();
            });
            item->setCheckable(true);
            item->setChecked(present);
            item->setEnabled(!present);
        }
    });
    addTextSection(domainDnsLabel,domainDnsRules,rulesHelp,presetDomains);
    layout->addStretch();
    connect(verify,&QCheckBox::toggled,warning,[this](bool checked){warning->setVisible(!checked);});
    connect(allowUnverifiedNodes,&QCheckBox::toggled,nodeWarning,&QLabel::setVisible);
    connect(address,&QLineEdit::textChanged,this,&ServerSettingsWidget::serverChanged);
    connect(port,&QSpinBox::valueChanged,this,&ServerSettingsWidget::serverChanged);
    retranslate();
}
void ServerSettingsWidget::updateRoutingFields() {
    const bool local=routingMode->currentData().toString()==DefaultSettings::LocalProxyMode;
    routingHelp->setText(local
        ? tr("Configure your browser or SSH client to use this proxy. System routing and DNS stay unchanged.")
        : tr("Routes campus traffic for your apps, including browsers and SSH. Changing system routes and DNS requires authorization."));
    routingMode->setAccessibleDescription(routingHelp->text());
    form->setRowVisible(socksPort,local);
    form->setRowVisible(httpPort,local);
    clashHelp->setVisible(local);
    clashTargetsLabel->setVisible(local);
    clashTargets->setVisible(local);
#if defined(Q_OS_LINUX)
    routingWarning->setVisible(!local);
#endif
    QString help=tr("Choose how JustConnect looks up specific domains. Use one domain per line, optionally followed by a DNS server's IPv4 address. With no server specified, JustConnect uses gateway DNS.");
#ifndef Q_OS_WIN
    if (!local) help+=" "+tr("In Automatic routing, use the local proxy for domains the gateway does not publish.");
#endif
    rulesHelp->setText(help);
}
void ServerSettingsWidget::changeEvent(QEvent *event) {
    QWidget::changeEvent(event);
    if(event->type()==QEvent::LanguageChange) retranslate();
}
void ServerSettingsWidget::retranslate() {
    addressLabel->setText(tr("Address"));
    portLabel->setText(tr("Port"));
    qobject_cast<QLabel *>(form->labelForField(routingMode))->setText(tr("Routing mode"));
    routingMode->setItemText(0,tr("Automatic routing"));
    routingMode->setItemText(1,tr("Local proxy only"));
#if defined(Q_OS_LINUX)
    const auto availability=linuxNetworkHelperAvailability(LinuxDnsCheck::Configuration);
    if (availability==LinuxHelperAvailability::Ready)
        routingWarning->setText(tr("Connecting with automatic routing asks for administrator authorization (polkit password) once per application start."));
    else
        routingWarning->setText(linuxRoutingGuidance(availability)
            + QChar('\n') + tr("You can choose “Local proxy only” to leave system DNS unchanged."));
#endif
    qobject_cast<QLabel *>(form->labelForField(socksPort))->setText(tr("Local SOCKS5 port"));
    socksPort->setSpecialValueText(tr("Required"));
    qobject_cast<QLabel *>(form->labelForField(httpPort))->setText(tr("Local HTTP port"));
    httpPort->setSpecialValueText(tr("Off"));
    clashHelp->setText(tr("Import or copy the script from the connection menu. After importing, reactivate profiles in Clash Verge Rev."));
    clashTargetsLabel->setText(tr("Additional Clash destinations"));
    clashTargets->setPlaceholderText(tr("Optional. One IPv4 address and TCP port per line, e.g. 192.0.2.10:22"));
    verify->setText(tr("Verify server certificate"));
    warning->setText(tr("The server's identity will not be verified."));
    allowUnverifiedNodes->setText(tr("Skip tunnel verification"));
    nodeWarning->setText(tr("The tunnel peer will not be verified. Sign-in verification is unchanged."));
    caLabel->setText(tr("Server CA"));
    caPem->setAccessibleName(tr("Server CA"));
    caPem->setPlaceholderText(tr("Optional server CA in PEM format. Leave empty to use system trust."));
    domainDnsLabel->setText(tr("Per-domain DNS"));
    presetDomains->setText(tr("Preset domains"));
    presetDomains->setToolTip(tr("Select a domain to add it to the draft. Checked domains already have a rule."));
    presetDomains->setAccessibleDescription(presetDomains->toolTip());
    updateRoutingFields();
}
void ServerSettingsWidget::load(const QSettings &settings) {
    const QSignalBlocker blocker(this);
    const auto host = settings.value("JustConnect/ServerAddress").toString();
    const auto number = settings.value("JustConnect/ServerPort", 443).toInt();
    routingMode->setCurrentIndex(qMax(0,routingMode->findData(settings.value(DefaultSettings::RoutingModeKey))));
    socksPort->setValue(settings.value(DefaultSettings::SocksPortKey,DefaultSettings::DefaultSocksPort).toInt());
    httpPort->setValue(settings.value(DefaultSettings::HTTPPortKey,DefaultSettings::DefaultHTTPPort).toInt());
    builtIn = DefaultSettings::isBuiltInConnection(settings);
    address->setText(host);
    address->setReadOnly(builtIn);
    port->setValue(number);
    if (port->isReadOnly()!=builtIn) {
        port->setReadOnly(builtIn);
        // Refresh the read-only stylesheet selector when import changes the endpoint type.
        if (port->testAttribute(Qt::WA_WState_Polished)) port->style()->polish(port);
    }
    verify->setChecked(settings.value("JustConnect/TLSVerify", TlsOptions{}.verify).toBool());
    caPem->setPlainText(settings.value("JustConnect/TLSCAPEM").toString());
    allowUnverifiedNodes->setChecked(settings.value("JustConnect/AllowUnverifiedNodes", TlsOptions{}.allowUnverifiedNodes).toBool());
    domainDnsRules->setPlainText(settings.value(DefaultSettings::DomainDnsRules).toString());
    clashTargets->setPlainText(settings.value(DefaultSettings::AdditionalClashTargets).toString());
}

QString ServerSettingsWidget::serverAddress() const { return address->text().trimmed(); }
int ServerSettingsWidget::serverPort() const { return port->value(); }
bool ServerSettingsWidget::isBuiltIn() const { return builtIn; }

void ServerSettingsWidget::setEndpointTabOrder(QWidget *before,QWidget *after) {
    setTabOrder({before,address,port,after});
}

void ServerSettingsWidget::setQueryActive(bool active) {
    address->setEnabled(!active);
    port->setEnabled(!active);
    setEnabled(!active);
}

int ServerSettingsWidget::focusError(Field field, int line)
{
    switch (field) {
    case Field::Address: address->setFocus(); address->selectAll(); return 0;
    case Field::SocksPort: socksPort->setFocus(); socksPort->selectAll(); return 0;
    case Field::HttpPort: httpPort->setFocus(); httpPort->selectAll(); return 0;
    case Field::ServerCA: caPem->setFocus(); return 0;
    case Field::DomainDNS:
    case Field::ClashTargets: break;
    }
    auto *editor=field==Field::DomainDNS ? domainDnsRules : clashTargets;
    editor->setFocus();
    // settingsValues trims leading blank lines before validation.
    auto first=editor->document()->begin();
    while (first.isValid() && first.text().trimmed().isEmpty()) first=first.next();
    line+=first.blockNumber();
    QTextCursor cursor(editor->document()->findBlockByNumber(line-1));
    cursor.movePosition(QTextCursor::EndOfBlock,QTextCursor::KeepAnchor);
    editor->setTextCursor(cursor);
    editor->ensureCursorVisible();
    return line;
}

QVariantMap ServerSettingsWidget::endpointValues() const {
    return {{"JustConnect/ServerAddress",serverAddress()},{"JustConnect/ServerPort",serverPort()},
        {"Common/NeedsConfiguration",false}};
}

QVariantMap ServerSettingsWidget::networkValues() const {
    return {{"JustConnect/TLSVerify",verify->isChecked()},{"JustConnect/TLSCAPEM",caPem->toPlainText()},
        {"JustConnect/AllowUnverifiedNodes",allowUnverifiedNodes->isChecked()},
        {"JustConnect/ConnectionKind", builtIn ? DefaultSettings::builtInConnection().value("JustConnect/ConnectionKind") : QVariant("Custom")},
        {DefaultSettings::DomainDnsRules,domainDnsRules->toPlainText().trimmed()},
        {DefaultSettings::AdditionalClashTargets,clashTargets->toPlainText().trimmed()},
        {DefaultSettings::RoutingModeKey,routingMode->currentData()},{DefaultSettings::SocksPortKey,socksPort->value()},
        {DefaultSettings::HTTPPortKey,httpPort->value()}};
}
