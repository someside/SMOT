
#ifndef SMOT_GUI_THEME_H
#define SMOT_GUI_THEME_H

#include <windows.h>
#include <string>

namespace ui_theme {

    // =====================================
    // 1. 全局配色
    // =====================================

    inline constexpr COLORREF BACKGROUND =
        RGB(241, 245, 249);

    inline constexpr COLORREF HEADER =
        RGB(18, 51, 68);

    inline constexpr COLORREF CARD =
        RGB(255, 255, 255);

    inline constexpr COLORREF BORDER =
        RGB(219, 227, 234);

    inline constexpr COLORREF PRIMARY =
        RGB(15, 118, 110);

    inline constexpr COLORREF PRIMARY_PRESSED =
        RGB(17, 94, 89);

    inline constexpr COLORREF SECONDARY =
        RGB(240, 245, 248);

    inline constexpr COLORREF SECONDARY_PRESSED =
        RGB(219, 229, 236);

    inline constexpr COLORREF TEXT =
        RGB(30, 41, 59);

    inline constexpr COLORREF MUTED =
        RGB(100, 116, 139);

    inline constexpr COLORREF DISABLED =
        RGB(226, 232, 240);

    inline constexpr COLORREF LOG_BG =
        RGB(237, 244, 247);

    // =====================================
    // 2. GDI 资源管理
    // =====================================

    struct Theme {

        HBRUSH backgroundBrush =
            CreateSolidBrush(BACKGROUND);

        HBRUSH headerBrush =
            CreateSolidBrush(HEADER);

        HBRUSH cardBrush =
            CreateSolidBrush(CARD);

        HBRUSH logBrush =
            CreateSolidBrush(LOG_BG);

        HFONT titleFont = nullptr;

        HFONT sectionFont = nullptr;

        HFONT buttonFont = nullptr;

        static HFONT makeFont(
            int points,
            int weight,
            int dpi
        ) {
            return CreateFontW(
                -MulDiv(points, dpi, 72),
                0, 0, 0,
                weight,
                FALSE, FALSE, FALSE,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                DEFAULT_PITCH | FF_DONTCARE,
                L"Microsoft YaHei UI"
            );
        }

        void initialize(int dpi) {

            titleFont =
                makeFont(17, FW_BOLD, dpi);

            sectionFont =
                makeFont(11, FW_SEMIBOLD, dpi);

            buttonFont =
                makeFont(10, FW_SEMIBOLD, dpi);
        }

        ~Theme() {

            DeleteObject(backgroundBrush);
            DeleteObject(headerBrush);
            DeleteObject(cardBrush);
            DeleteObject(logBrush);

            if (titleFont) {
                DeleteObject(titleFont);
            }

            if (sectionFont) {
                DeleteObject(sectionFont);
            }

            if (buttonFont) {
                DeleteObject(buttonFont);
            }
        }
    };

    inline Theme theme;

    // =====================================
    // 3. DPI 坐标转换
    // =====================================

    inline int px(int value, int dpi) {
        return MulDiv(value, dpi, 96);
    }

    // =====================================
    // 4. 绘制圆角矩形
    // =====================================

    inline void roundedRect(
        HDC dc,
        RECT rect,
        COLORREF background,
        COLORREF border,
        int radius
    ) {

        int saved = SaveDC(dc);

        SelectObject(
            dc,
            GetStockObject(DC_BRUSH)
        );

        SelectObject(
            dc,
            GetStockObject(DC_PEN)
        );

        SetDCBrushColor(dc, background);

        SetDCPenColor(dc, border);

        RoundRect(
            dc,
            rect.left,
            rect.top,
            rect.right,
            rect.bottom,
            radius,
            radius
        );

        RestoreDC(dc, saved);
    }

    // =====================================
    // 5. 绘制功能卡片
    // =====================================

    inline void drawCard(
        HDC dc,
        int x,
        int y,
        int width,
        int height,
        int dpi
    ) {

        RECT rect{
            px(x, dpi),
            px(y, dpi),
            px(x + width, dpi),
            px(y + height, dpi)
        };

        roundedRect(
            dc,
            rect,
            CARD,
            BORDER,
            px(12, dpi)
        );
    }

    // =====================================
    // 6. 绘制整个页面背景
    // =====================================

    inline void paintBackground(
        HWND hwnd,
        HDC dc,
        int dpi
    ) {

        RECT client{};

        GetClientRect(hwnd, &client);

        FillRect(
            dc,
            &client,
            theme.backgroundBrush
        );

        // 深蓝色顶部标题区
        RECT header{
            0,
            0,
            client.right,
            px(62, dpi)
        };

        FillRect(
            dc,
            &header,
            theme.headerBrush
        );

        // 密钥和网络配置
        drawCard(
            dc, 12, 70, 866, 100, dpi
        );

        // 发送方
        drawCard(
            dc, 12, 182, 425, 350, dpi
        );

        // 接收方
        drawCard(
            dc, 450, 182, 428, 350, dpi
        );

        // 运行日志
        drawCard(
            dc, 12, 543, 866, 155, dpi
        );
    }

    // =====================================
    // 7. 自绘按钮
    // =====================================

    inline void drawButton(
        const DRAWITEMSTRUCT& item,
        bool primary,
        int dpi
    ) {

        HDC dc = item.hDC;

        RECT rect = item.rcItem;

        bool disabled =
            (item.itemState & ODS_DISABLED) != 0 ||
            !IsWindowEnabled(item.hwndItem);

        bool pressed =
            (item.itemState & ODS_SELECTED) != 0;

        bool focused =
            (item.itemState & ODS_FOCUS) != 0;

        COLORREF background;
        COLORREF foreground;
        COLORREF border;

        // 不同交互状态采用不同颜色
        if (disabled) {

            background = DISABLED;

            foreground = MUTED;

            border = DISABLED;

        } else if (primary) {

            background = pressed
                ? PRIMARY_PRESSED
                : PRIMARY;

            foreground = RGB(255, 255, 255);

            border = background;

        } else {

            background = pressed
                ? SECONDARY_PRESSED
                : SECONDARY;

            foreground = TEXT;

            border = BORDER;
        }

        int saved = SaveDC(dc);

        FillRect(
            dc,
            &rect,
            theme.cardBrush
        );

        roundedRect(
            dc,
            rect,
            background,
            border,
            px(8, dpi)
        );

        // 获取原按钮的文字
        int length =
            GetWindowTextLengthW(item.hwndItem);

        std::wstring text(length + 1, L'\0');

        int copied = GetWindowTextW(
            item.hwndItem,
            text.data(),
            length + 1
        );

        text.resize(copied);

        HFONT font = theme.buttonFont;

        if (!font) {

            font = reinterpret_cast<HFONT>(
                SendMessageW(
                    item.hwndItem,
                    WM_GETFONT,
                    0, 0
                )
            );
        }

        if (font) {
            SelectObject(dc, font);
        }

        SetBkMode(dc, TRANSPARENT);

        SetTextColor(dc, foreground);

        RECT textRect = rect;

        InflateRect(
            &textRect,
            -px(4, dpi),
            0
        );

        DrawTextW(
            dc,
            text.c_str(),
            static_cast<int>(text.size()),
            &textRect,
            DT_CENTER |
            DT_VCENTER |
            DT_SINGLELINE |
            DT_END_ELLIPSIS |
            DT_NOPREFIX
        );

        // 保留键盘操作时的焦点反馈
        if (focused && !disabled &&
            !(item.itemState & ODS_NOFOCUSRECT)) {

            RECT focusRect = rect;

            InflateRect(
                &focusRect,
                -px(4, dpi),
                -px(4, dpi)
            );

            DrawFocusRect(dc, &focusRect);
        }

        RestoreDC(dc, saved);
    }

}

#endif
