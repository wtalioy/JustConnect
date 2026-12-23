#pragma once

#include <QHeaderView>
#include <QStyledItemDelegate>
#include <QTimer>
#include <QTreeWidget>

class WrappedItemDelegate final : public QStyledItemDelegate {
public:
    explicit WrappedItemDelegate(QTreeWidget *tree) : QStyledItemDelegate(tree), tree(tree) {
        // A resize can change several columns before the cached row heights are needed.
        layout.setSingleShot(true);
        layout.callOnTimeout(tree,&QTreeWidget::doItemsLayout);
        connect(tree->header(),&QHeaderView::sectionResized,this,[this]{layout.start();});
    }
    QSize sizeHint(const QStyleOptionViewItem &option,const QModelIndex &index) const override {
        // Measure at the width used for painting, inside the style's item padding.
        auto cell=option;
        initStyleOption(&cell,index);
        cell.features |= QStyleOptionViewItem::WrapText;
        cell.rect=QRect(0,0,tree->columnWidth(index.column()),tree->viewport()->height());
        cell.rect=tree->style()->subElementRect(QStyle::SE_ItemViewItemText,&cell,tree);
        return QStyledItemDelegate::sizeHint(cell,index);
    }
private:
    QTreeWidget *tree;
    QTimer layout;
};
