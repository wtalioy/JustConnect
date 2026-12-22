#include "ui_graphcaptchawindow.h"
#include "graphcaptchawindow.h"
#include <QEvent>

#include "captchacanvas.h"

#include <QBuffer>
#include <QImageReader>
#include "corelib/abi/constants.h"
#include <QJsonArray>
#include <QJsonObject>
#include <QLineEdit>
#include <QPushButton>

GraphCaptchaWindow::GraphCaptchaWindow(QWidget *parent) : QDialog(parent), ui(new Ui::GraphCaptchaWindow)
{
    ui->setupUi(this);

    setWindowModality(Qt::WindowModal);
    setAttribute(Qt::WA_DeleteOnClose);
    auto *reset=ui->buttonBox->button(QDialogButtonBox::Reset);
    reset->setAutoDefault(false);
    ui->buttonBox->setTranslation([this,reset] {
        ui->buttonBox->button(QDialogButtonBox::Ok)->setText(tr("Verify"));
        reset->setText(tr("Clear"));
        reset->setAccessibleName(tr("Clear points"));
    });
    connect(ui->codeEdit, &QLineEdit::textChanged, this, &GraphCaptchaWindow::validate);
    connect(ui->canvas, &CaptchaCanvas::pointsChanged, this, &GraphCaptchaWindow::validate);
    connect(reset, &QAbstractButton::clicked, ui->canvas, &CaptchaCanvas::clearAll);
}

GraphCaptchaWindow::~GraphCaptchaWindow()
{
    delete ui;
}

void GraphCaptchaWindow::setGraph(const QByteArray &image, bool useTextInput)
{
    textInputMode = useTextInput;
    QPixmap graph;
    if (image.size() <= JC_MAX_AUTH_IMAGE) {
        QBuffer buffer;
        buffer.setData(image);
        buffer.open(QIODevice::ReadOnly);
        QImageReader reader(&buffer);
        const auto format = reader.format();
        if (format == "png" || format == "jpeg" || format == "gif") {
            const QSize size = reader.size();
            if (size.isValid() && size.width() <= JC_MAX_AUTH_DIMENSION
                && size.height() <= JC_MAX_AUTH_DIMENSION
                && qint64(size.width()) * size.height() <= JC_MAX_AUTH_PIXELS)
                graph = QPixmap::fromImage(reader.read());
        }
    }
    const bool loaded=!graph.isNull();
    ui->canvas->setImage(graph);
    ui->canvas->setVisible(loaded);
    ui->canvas->setEnabled(!textInputMode);
    ui->codeEdit->clear();
    ui->codeEdit->setVisible(loaded && textInputMode);
    ui->buttonBox->button(QDialogButtonBox::Reset)->setVisible(loaded && !textInputMode);
    ui->buttonBox->button(QDialogButtonBox::Ok)->setVisible(loaded);
    validate();
    if (!loaded) resize(width(), sizeHint().height());
    else if (textInputMode) ui->codeEdit->setFocus();
    else ui->canvas->setFocus();
}

void GraphCaptchaWindow::accept()
{
    if (!validate()) return;

    if (textInputMode)
    {
        emit finishCaptcha({{"code", ui->codeEdit->text().trimmed()}});
    }
    else
    {
        QJsonObject obj;
        QJsonArray points;
        for (const auto &point : ui->canvas->pointsPx())
        {
            points.append(QJsonObject{{"x", int(point.x())}, {"y", int(point.y())}});
        }
        obj.insert("points", points);
        obj.insert("width", ui->canvas->image().width());
        obj.insert("height", ui->canvas->image().height());
        emit finishCaptcha(obj);
    }

    QDialog::accept();
}

void GraphCaptchaWindow::changeEvent(QEvent *event)
{
    QDialog::changeEvent(event);
    if (event->type()==QEvent::LanguageChange) {ui->retranslateUi(this);validate();}
}

bool GraphCaptchaWindow::validate()
{
    const auto count=ui->canvas->pointsPx().size();
    ui->buttonBox->button(QDialogButtonBox::Reset)->setEnabled(count>0);
    bool ready=false;
    if (ui->canvas->image().isNull()) {
        ui->codeLabel->setText(tr("The verification image could not be loaded. Retry the connection."));
    } else if (textInputMode) {
        const auto code=ui->codeEdit->text().trimmed();
        const bool tooLong=code.toUtf8().size()>JC_MAX_AUTH_CODE;
        ui->codeLabel->setText(tooLong ? tr("Verification code is too long") : tr("Enter the characters in the image."));
        ready=!code.isEmpty() && !tooLong;
    } else {
        ui->codeLabel->setText(tr("Select the requested points. Arrow keys move; Space selects."));
        ready=count>0 && count<=JC_MAX_AUTH_POINTS;
    }
    ui->buttonBox->button(QDialogButtonBox::Ok)->setEnabled(ready);
    return ready;
}
