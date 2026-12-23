#pragma once

#include "presentation/presentationhelpers.h"

class QComboBox;
class QJsonArray;

class ControllerSelectionDialog final : public PresentationHelpers::ContentDialog {
    Q_OBJECT
public:
    ControllerSelectionDialog(QWidget *parent,bool settings);
    void showControllers(const QJsonArray &candidates,bool available,const QString &saved);
    void saveFailed();

signals:
    void refreshRequested();
    void selected(const QString &address);

protected:
    void changeEvent(QEvent *event) override;

private:
    void updateForm();
    void updateSubmit();
    void translate();
    void showError(const char *message);
    bool manual() const;

    const bool settings;
    bool available = false;
    bool automaticAllowed = false;
    const char *problem = nullptr;
    QLabel *label, *hint, *addressLabel, *error;
    QComboBox *choices;
    QLineEdit *address;
    QPushButton *retry, *submit;
};
