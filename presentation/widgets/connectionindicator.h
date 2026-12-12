#pragma once

#include <QIcon>
#include <QPainter>
#include <QWidget>

class ConnectionIndicator final : public QWidget {
public:
    explicit ConnectionIndicator(QWidget *parent=nullptr) : QWidget(parent) {
        setSizePolicy(QSizePolicy::Fixed,QSizePolicy::Maximum);
    }
    QSize sizeHint() const override { return {84,84}; }
    QSize minimumSizeHint() const override { return {56,56}; }
    void setArtwork(const QIcon &icon,bool warning) {
        artwork=icon;
        showWarning=warning;
        update();
    }

protected:
    void paintEvent(QPaintEvent *) override {
        QPainter painter(this);
        const int side=qMin(width(),height());
        QRect area((width()-side)/2,(height()-side)/2,side,side);
        // The warning artwork already includes its own circular background.
        if (!showWarning) {
            painter.setRenderHint(QPainter::Antialiasing);
            painter.setPen(Qt::NoPen);
            painter.setBrush(QColor("#ebeeff"));
            painter.drawEllipse(area);
            const int inset=side/7;
            area.adjust(inset,inset,-inset,-inset);
        }
        artwork.paint(&painter,area);
    }

private:
    QIcon artwork;
    bool showWarning=false;
};
