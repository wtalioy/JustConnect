#pragma once
#include <QWidget>
#include <QVariantMap>
class QFormLayout;
class QLabel;
class QCheckBox;
class QComboBox;
class QPlainTextEdit;
class QPushButton;
class QLineEdit;
class QSettings;
class QSpinBox;

class ServerSettingsWidget : public QWidget {
    Q_OBJECT
public:
    explicit ServerSettingsWidget(QFormLayout *endpointForm, QWidget *parent = nullptr);
    void setEndpointTabOrder(QWidget *before,QWidget *after);
    void setQueryActive(bool active);
    void load(const QSettings &settings);
    QVariantMap endpointValues() const;
    QVariantMap networkValues() const;
    QString serverAddress() const;
    int serverPort() const;
    bool isBuiltIn() const;
    enum class Field { Address, SocksPort, HttpPort, ServerCA, DomainDNS, ClashTargets };
    int focusError(Field field, int line = 0);
signals:
    void serverChanged();
protected:
    void changeEvent(QEvent *event) override;
private:
    void retranslate();
    void updateRoutingFields();
    QFormLayout *form;
    QLabel *addressLabel, *portLabel;
    QLabel *warning, *nodeWarning, *rulesHelp, *domainDnsLabel, *caLabel, *clashHelp, *clashTargetsLabel, *routingWarning, *routingHelp;
    QLineEdit *address;
    QSpinBox *port, *socksPort, *httpPort;
    QComboBox *routingMode;
    QCheckBox *verify;
    QCheckBox *allowUnverifiedNodes;
    QPlainTextEdit *caPem;
    QPlainTextEdit *domainDnsRules;
    QPushButton *presetDomains;
    QPlainTextEdit *clashTargets;
    bool builtIn = false;
};
