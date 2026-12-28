#include "core/render.hpp"

#include "core/atomic.hpp"
#include "core/explanation.hpp"
#include "core/hud.hpp"
#include "core/images.hpp"
#include "core/panel.hpp"
#include "core/play.hpp"
#include "core/view.hpp"
#include "core/widget.hpp"
#include "ol/feature.hpp"
#include "ol/game.hpp"
#include "ol/gfx.hpp"
#include "ol/log.hpp"
#include "ol_version.hpp"

namespace ol {

namespace {

constexpr uint32_t white = 0xFFFFFF;
constexpr uint32_t disabledColor = 0x8C8C8C;
constexpr uint32_t noteColor = 0xA8A8A8;
constexpr double backdropAlpha = 0.60; /* behind what stands outside of the panel */

/* The Interaction Menu style: a GTA Online-like black box in the upper left corner. */
constexpr uint32_t ixSelectedText = 0x101010;
constexpr uint32_t ixDisabledText = 0x7C7C7C;
constexpr uint32_t ixHeadingText = 0xB4B4B4;
constexpr uint32_t ixRowText = 0xFFFFFF;
constexpr uint32_t ixValueText = 0xD6D6D6;
constexpr uint32_t ixCreditText = 0xB0B0B0;
constexpr float creditSize = 24.0F;
constexpr char creditText[] = "github.com/0xFlan";
constexpr char basedText[] = "Based on Open Leonida";

/* Panel layout in stage units at a scale of 100%. */
constexpr float textSize = 34.0F;
constexpr float headingSize = 32.0F;
constexpr float paddingLeft = 13.7F;
constexpr float paddingRight = 17.1F;
constexpr float labelAfterIcon = 72.5F;
constexpr float edgeThickness = 2.45F; /* of a bar */

/* Text for one text field. */
class Html {
  public:
    Html(Align align, const TextSpan &span) {
        TextWriter out(text_);
        writeHtmlLine(out, align, {&span, 1});
    }

    Html(const TextSpan &name, int32_t position, int32_t count) {
        TextWriter out(text_);
        writeHtmlChoice(out, name, position, count);
    }

    [[nodiscard]] const char *text() const { return text_; }

  private:
    char text_[htmlCapacity];
};

double opacity(int32_t percent) {
    return static_cast<double>(percent) * 0.01;
}

bool isInteraction(const Theme &theme) {
    return theme.style == static_cast<int32_t>(MenuStyle::Interaction);
}

void upperAscii(char *out, size_t size, const char *text) {
    size_t i = 0;
    for (size_t at = 0; text[at] != '\0' && i + 1 < size;) {
        const auto first = static_cast<uint8_t>(text[at]);
        const auto second = static_cast<uint8_t>(text[at + 1]);
        if (first == 0xC3 && second >= 0xA0 && second <= 0xBE && second != 0xB7 && i + 2 < size) {
            out[i++] = static_cast<char>(first);
            out[i++] = static_cast<char>(second - 0x20);
            at += 2;
            continue;
        }
        out[i++] = (first >= 'a' && first <= 'z') ? static_cast<char>(first - 'a' + 'A') : static_cast<char>(first);
        at++;
    }
    if (size > 0) {
        out[i] = '\0';
    }
}

/* Text of a bar. */
TextSpan titleSpan(const Theme &theme, const char *text, int32_t size) {
    return {
        .text = text,
        .size = size,
        .color = colorOf(theme, ColoredPart::TitleText),
        .font = static_cast<TextFont>(theme.titleFont),
    };
}

/* How the texts of all rows look. */
struct RowStyle {
    uint32_t heading;
    uint32_t label;
    uint32_t value;
    TextFont font;
    bool interaction = false;
    uint32_t selected = ixSelectedText; /* text on the white selected row */
};

/* A line of text goes in the middle of a box. */
Box textLine(const Box &box, int32_t size) {
    constexpr float lineHeight = 1.45F; /* of the font size */
    return box.moved(0.0F, (box.height - (static_cast<float>(size) * lineHeight)) * 0.5F);
}

int32_t fontSize(const Panel &panel, float size) {
    return static_cast<int32_t>(panel.content * size);
}

/* The objects of one row. */
struct RowObjects {
    gfx::Text label;
    gfx::Text value;
    gfx::Image iconBack;
    gfx::Image icon;
    gfx::Tint iconTint;
    uint32_t iconColor = 0;

    bool createIcons(const gfx::Object &menu) {
        return iconBack.create(menu) && icon.create(menu) && iconTint.create(icon.object());
    }

    bool createTexts(const gfx::Object &menu, const gfx::TextShadow &shadow) {
        return label.create(menu, shadow) && value.create(menu, shadow);
    }

    void hideIcon() const {
        icon.hide();
        iconBack.hide();
    }

    void hide() const {
        label.setVisible(false);
        value.setVisible(false);
        hideIcon();
    }

    void updateIcon(const Panel &panel, const Box &box, const Icon &look, bool show);
    void updateHeading(const RowPainter &painter, const RowStyle &style, int32_t index, const ViewRow &row) const;
    void update(const RowPainter &painter, const RowStyle &style, int32_t index, const ViewRow &row);

  private:
    void updateValue(const RowPainter &painter, const RowStyle &style, int32_t index, const ViewRow &row,
                     float labelEnd) const;
    void showChoice(const Box &box, const TextSpan &name, const ViewRow &row, float space) const;
};

void showIcon(gfx::Image &image, uint32_t texture, const Box &box) {
    if (texture == 0) {
        image.hide();
        return;
    }
    image.show(iconUrl(texture).text(), texture);
    image.poll();
    image.place(box);
}

void RowObjects::updateIcon(const Panel &panel, const Box &box, const Icon &look, bool show) {
    if (!show) {
        hideIcon();
        return;
    }
    const float size = panel.content * 42.75F;
    const Box place = {
        .x = box.x + (panel.scale * 36.7F) - (size * 0.5F),
        .y = box.y + ((box.height - size) * 0.5F),
        .width = size,
        .height = size,
    };
    showIcon(iconBack, look.back, place);
    showIcon(icon, look.texture, place);
    if (iconColor != look.color) {
        iconColor = look.color;
        iconTint.set(look.color ? look.color : white);
    }
}

void RowObjects::updateHeading(const RowPainter &painter, const RowStyle &style, int32_t index,
                               const ViewRow &row) const {
    const Panel &panel = painter.panel();
    const int32_t size = fontSize(panel, headingSize);
    if (style.interaction) {
        char upper[sizeof(row.label)];
        upperAscii(upper, sizeof upper, row.label);
        Box box = panel.row(index);
        box.x += panel.scale * paddingLeft;
        box.width -= panel.scale * (paddingLeft + paddingRight);
        label.place(Html(Align::Left, {.text = upper, .size = size, .color = style.heading, .font = style.font}).text(),
                    textLine(box, size));
        value.setVisible(false);
        hideIcon();
        return;
    }
    const Html html(Align::Center, {.text = row.label, .size = size, .color = style.heading, .font = style.font});
    label.place(html.text(), textLine(panel.row(index), size));
    value.setVisible(false);
    hideIcon();
    painter.drawHeadingLines(index, label.textWidth());
}

/* Shows a choice with its position, or only one of them when both would cover the label. */
void RowObjects::showChoice(const Box &box, const TextSpan &name, const ViewRow &row, float space) const {
    const float gap = static_cast<float>(name.size) * 0.4F;
    const auto fits = [&] { return value.textWidth() + gap < space; };
    if (row.choices > 0) {
        value.place(Html(name, row.position, row.choices).text(), box);
        if (fits()) {
            return;
        }
    }
    value.place(Html(Align::Right, name).text(), box, name.text[0] != '\0');
    if (fits()) {
        return;
    }
    if (row.choices == 0) {
        value.setVisible(false);
        return;
    }
    const TextSpan none = {.text = "", .size = name.size, .color = name.color};
    value.place(Html(none, row.position, row.choices).text(), box);
    value.setVisible(fits());
}

/* The value and the control. `labelEnd` is where the label ends. */
void RowObjects::updateValue(const RowPainter &painter, const RowStyle &style, int32_t index, const ViewRow &row,
                             float labelEnd) const {
    const Panel &panel = painter.panel();
    const int32_t size = fontSize(panel, textSize);
    const bool dark = style.interaction && row.selected;
    const uint32_t color = row.disabled ? (style.interaction ? ixDisabledText : disabledColor)
                                        : (dark ? style.selected : style.value);
    const TextSpan text = {
        .text = row.value,
        .size = size,
        .color = color,
        .font = style.font,
    };
    Align align = Align::Right;
    Box box = textLine(panel.row(index), size);
    const float right = box.right();
    box.width -= panel.scale * paddingRight;
    switch (row.control) {
    case Control::Submenu:
        painter.drawSubmenuArrow(index, dark);
        break;
    case Control::Switch:
        painter.drawSwitch(index, row.on, dark);
        break;
    case Control::Slider:
        painter.drawSlider(index, labelEnd, row.fill, dark);
        align = Align::Center;
        box.width = 2.0F * panel.scale * RowPainter::sliderTextMiddle;
        box.x = right - box.width;
        break;
    case Control::Choice:
        painter.drawChoiceArrows(index, dark);
        box.width = right - box.x - (panel.scale * RowPainter::choiceTextEnd);
        showChoice(box, text, row, box.right() - labelEnd);
        return;
    default:
        break;
    }
    value.place(Html(align, text).text(), box, row.value[0] != '\0');
}

void RowObjects::update(const RowPainter &painter, const RowStyle &style, int32_t index, const ViewRow &row) {
    const Panel &panel = painter.panel();
    const Box box = panel.row(index);
    const int32_t size = fontSize(panel, textSize);
    const bool showIcon = !style.interaction && row.icon.texture != 0;
    const float indent = panel.scale * (showIcon ? labelAfterIcon : paddingLeft);
    updateIcon(panel, box, row.icon, showIcon);

    Box text = textLine(box, size);
    text.x += indent;
    text.width -= indent + (panel.scale * paddingRight);
    char upper[sizeof(row.label)];
    const char *labelText = row.label;
    if (style.interaction) {
        upperAscii(upper, sizeof upper, row.label);
        labelText = upper;
    }
    const uint32_t color = row.disabled ? (style.interaction ? ixDisabledText : disabledColor)
                                        : (style.interaction && row.selected ? style.selected : style.label);
    label.place(Html(Align::Left, {.text = labelText, .size = size, .color = color, .font = style.font}).text(), text);
    const float labelEnd = text.x + label.textWidth();
    const bool dark = style.interaction && row.selected;
    updateValue(painter, style, index, row, row.changed ? painter.drawChangedDot(index, labelEnd, dark) : labelEnd);
}

/* The three texts of a title bar. */
struct TitleTexts {
    gfx::Text left;
    gfx::Text middle;
    gfx::Text right;

    bool create(const gfx::Object &menu, const gfx::TextShadow &shadow) {
        return left.create(menu, shadow) && middle.create(menu, shadow) && right.create(menu, shadow);
    }

    void hide() const {
        left.setVisible(false);
        middle.setVisible(false);
        right.setVisible(false);
    }

    void place(const Panel &panel, const Theme &theme, const char *leftText, const char *middleText,
               const char *rightText) const;
};

void TitleTexts::place(const Panel &panel, const Theme &theme, const char *leftText, const char *middleText,
                       const char *rightText) const {
    const int32_t size = fontSize(panel, textSize);
    if (isInteraction(theme)) {
        const Box line = textLine(panel.titleBar, size);
        Box leftBox = line;
        leftBox.x += panel.scale * paddingLeft;
        leftBox.width *= 0.62F;
        Box rightBox = line;
        rightBox.x += line.width * 0.62F;
        rightBox.width = (line.width * 0.38F) - (panel.scale * paddingRight);
        char leftUpper[80];
        char rightUpper[148];
        upperAscii(leftUpper, sizeof leftUpper, leftText);
        upperAscii(rightUpper, sizeof rightUpper, rightText);
        left.place(Html(Align::Left, titleSpan(theme, leftUpper, size)).text(), leftBox);
        middle.setVisible(false);
        right.place(Html(Align::Right, titleSpan(theme, rightUpper, size)).text(), rightBox, rightText[0] != '\0');
        return;
    }
    const Box line = textLine(panel.titleBar, size);
    Box leftBox = line;
    leftBox.x += panel.scale * paddingLeft;
    leftBox.width *= 0.4F;
    Box rightBox = line;
    rightBox.x += line.width * 0.6F;
    rightBox.width = (line.width * 0.4F) - (panel.scale * paddingRight);
    const auto html = [&](Align align, const char *text) { return Html(align, titleSpan(theme, text, size)); };
    left.place(html(Align::Left, leftText).text(), leftBox);
    middle.place(html(Align::Center, middleText).text(), line, middleText[0] != '\0');
    right.place(html(Align::Right, rightText).text(), rightBox);
}

/* What is cut to the shape of a panel. */
struct PanelArt {
    gfx::MaskedLayer layer;
    gfx::Shape bars; /* behind the title and the selected row */
    gfx::Image header;
    gfx::Image footer;

    bool create(const gfx::Object &menu) {
        if (!layer.create(menu) || !bars.create(layer) || !header.create(layer) || !footer.create(layer)) {
            return false;
        }
        header.show(urls::header);
        footer.show(urls::footer);
        return true;
    }

    bool load() {
        header.poll();
        footer.poll();
        return header.isLoaded() && footer.isLoaded();
    }
};

/* What one button does. */
struct HintObjects {
    gfx::ButtonIcon icon;
    gfx::Text text;
    float width = 0.0F; /* of the text */
};

void showPart(const gfx::Image &image, const Box &box, bool visible) {
    if (visible) {
        image.place(box);
    } else {
        image.hide();
    }
}

/* Where an image goes that keeps its shape. The panel cuts off what is too wide. */
Box filled(const Box &box, float imageWidth, float imageHeight) {
    const float width = box.height * imageWidth / imageHeight;
    if (width <= box.width) {
        return box;
    }
    return {.x = box.x - ((width - box.width) * 0.5F), .y = box.y, .width = width, .height = box.height};
}

/* Everything the menu has in the movie. The game destroys it together with the movie. */
class MenuObjects {
  public:
    /* Builds the objects, unless they are there. The game may still be setting up its HUD, in which case building
     * works a moment later. */
    bool prepare();

    /* The objects are gone with their movie, so they are forgotten rather than released. */
    void forget() { __builtin_memset(static_cast<void *>(this), 0, sizeof *this); }

    /* Loads what is not there yet. Returns whether the menu can be shown. */
    bool loadImages();

    void updateOverlay(const Overlay &overlay);
    void updateMenu(const View &view);
    void hideMenu() const { menu_.setVisible(false); }

  private:
    bool build();
    bool buildBackground();
    bool buildFront();
    bool buildCard();

    void clearPanels() const;
    void drawPanel(const Panel &panel, const PanelArt &art, const Theme &theme) const;
    void useColors(const Theme &theme, ColoredPart left, ColoredPart right, double alpha) const;
    void updateCategories(const Panel &page, const View &view, const RowStyle &style);
    void updateHints(const Panel &panel, const View &view);
    void drawStrip(const Box &box, const Panel &panel, const Theme &theme) const;
    float placeHints(const Box &line, const View &view, float size);
    void updateCategoryButtons(const Panel &panel, const Theme &theme);
    void drawBar(const gfx::Shape &shape, const Box &box) const;
    void drawEdges(const gfx::Shape &shape, const Box &box, float thickness) const;
    void drawPageEdges(const Panel &panel, const Theme &theme) const;
    void drawBars(const gfx::Shape &shape, const Panel &panel, const Theme &theme, List<const ViewRow> rows) const;
    void updateCard(const Panel &panel, const View &view) const;

    gfx::Object root_;
    gfx::Object menu_;
    gfx::Shape shadowShape_;
    gfx::MaskedLayer blurLayer_; /* the blurred scene, cut to the panel */
    gfx::Image blur_;
    gfx::Tint blurTint_;
    gfx::Shape sheet_; /* over the blurred scene */
    PanelArt art_;
    PanelArt categoriesArt_;
    gfx::Shape marks_; /* the controls on the rows; see widget.hpp */
    gfx::Gradient gradient_;
    gfx::TextShadow textShadow_;
    TitleTexts title_;
    TitleTexts categoriesTitle_;
    gfx::Text credit_;
    gfx::Text based_;
    HintObjects hints_[Hints::most];
    ExplanationText explanation_;
    gfx::ButtonIcon categoryButtons_[2]; /* L1 and R1 */
    RowObjects rows_[mostRows];
    RowObjects categories_[mostRows];
    gfx::MaskedLayer cardLayer_; /* the bars around the preview picture */
    gfx::Shape cardSheet_;       /* behind the texts, and behind a picture with holes */
    gfx::Text cardTexts_[2];     /* title and caption */
    gfx::Text overlay_[mostOverlayLines];
    int32_t overlayUsed_ = 0; /* how many lines have had a text; the others show nothing */
    bool ready_ = false;
    uint32_t failures_ = 0; /* how often building it failed */
    uint32_t retryAt_ = 0;  /* the frame */
};

bool MenuObjects::prepare() {
    constexpr uint32_t mostTries = 20;
    constexpr uint32_t retryFrames = 60;
    if (ready_) {
        return true;
    }
    const uint32_t failures = failures_;
    const bool tooEarly = failures > 0 && static_cast<int32_t>(frameNumber() - retryAt_) < 0;
    if (failures >= mostTries || tooEarly) {
        return false;
    }
    ready_ = build();
    if (ready_) {
        log("[ol] gfx ui ready");
        return true;
    }
    forget();
    failures_ = failures + 1;
    retryAt_ = frameNumber() + retryFrames;
    return false;
}

/* What is added first is behind the rest, so the overlay is below the menu. */
bool MenuObjects::build() {
    if (!root_.openRoot() || !menu_.create("flash.display.Sprite") || !textShadow_.create()) {
        log("[ol] gfx root failed");
        return false;
    }
    for (gfx::Text &line : overlay_) {
        if (!line.create(root_, textShadow_)) {
            log("[ol] gfx overlay text failed");
            return false;
        }
    }
    if (!root_.addChild(menu_) || !buildBackground()) {
        log("[ol] gfx background failed");
        return false;
    }
    if (!buildFront()) {
        log("[ol] gfx rows failed");
        return false;
    }
    if (!buildCard()) {
        log("[ol] gfx preview card failed");
        return false;
    }
    hideMenu();
    return true;
}

bool MenuObjects::buildBackground() {
    constexpr double blurBrightness = 0.45;
    if (!shadowShape_.create(menu_) || !blurLayer_.create(menu_) || !blur_.create(blurLayer_) ||
        !blurTint_.create(blurLayer_) || !sheet_.create(menu_)) {
        return false;
    }
    blurTint_.set(blurBrightness, blurBrightness, blurBrightness);
    blur_.show(urls::blur);

    return categoriesArt_.create(menu_) && art_.create(menu_);
}

bool MenuObjects::buildFront() {
    for (int32_t i = 0; i < mostRows; i++) {
        if (!rows_[i].createIcons(menu_) || !categories_[i].createIcons(menu_)) {
            return false;
        }
    }
    if (!marks_.create(menu_) || !gradient_.create() || !title_.create(menu_, textShadow_) ||
        !categoriesTitle_.create(menu_, textShadow_) || !credit_.create(menu_, textShadow_) ||
        !based_.create(menu_, textShadow_)) {
        return false;
    }
    for (HintObjects &hint : hints_) {
        if (!hint.text.create(menu_, textShadow_)) {
            return false;
        }
    }
    if (!explanation_.create(menu_, textShadow_)) {
        return false;
    }
    for (int32_t i = 0; i < mostRows; i++) {
        if (!rows_[i].createTexts(menu_, textShadow_) || !categories_[i].createTexts(menu_, textShadow_)) {
            return false;
        }
    }
    return true;
}

bool MenuObjects::buildCard() {
    return cardLayer_.create(menu_) && cardSheet_.create(cardLayer_) && cardTexts_[0].create(menu_, textShadow_) &&
           cardTexts_[1].create(menu_, textShadow_);
}

bool MenuObjects::loadImages() {
    const bool hasArt = art_.load();
    const bool hasCategoriesArt = categoriesArt_.load();
    blur_.poll();
    return hasArt && hasCategoriesArt && blur_.isLoaded();
}

/* For what is drawn with the gradient from now on. */
void MenuObjects::useColors(const Theme &theme, ColoredPart left, ColoredPart right, double alpha) const {
    gradient_.setColors({.left = colorOf(theme, left), .right = colorOf(theme, right)}, alpha);
}

void MenuObjects::clearPanels() const {
    shadowShape_.clear();
    blurLayer_.mask().clear();
    sheet_.clear();
    blur_.place({.x = 0.0F, .y = 0.0F, .width = stageWidth, .height = stageHeight});
}

/* A tinted sheet over the blurred scene, on a soft black shadow that falls slightly downwards. */
void MenuObjects::drawPanel(const Panel &panel, const PanelArt &art, const Theme &theme) const {
    if (isInteraction(theme)) {
        shadowShape_.clear();
        blurLayer_.mask().clear();
        art.layer.mask().drawRound(panel.frame, 0.0F, white);
        const float edge = panel.scale * 3.0F;
        sheet_.drawRound(panel.frame.grown(edge), 0.0F, 0x000000, 0.90);
        sheet_.drawRound(panel.frame, 0.0F, 0x000000, 0.74);
        return;
    }
    constexpr double alphas[] = {0.07, 0.08, 0.09, 0.10, 0.11, 0.12, 0.13, 0.15};
    const float size = panel.scale * 31.5F;
    const float drop = panel.scale * 3.5F;
    for (int32_t i = 0; i < count(alphas); i++) {
        const float grow = size * (1.0F - (static_cast<float>(i) / static_cast<float>(count(alphas))));
        shadowShape_.drawRound(panel.frame.grown(grow).moved(0.0F, drop), panel.radius + grow, 0, alphas[i]);
    }
    blurLayer_.mask().drawRound(panel.frame, panel.radius, white);
    art.layer.mask().clear();
    art.layer.mask().drawRound(panel.frame, panel.radius, white);
    sheet_.drawRound(panel.frame, panel.radius, colorOf(theme, ColoredPart::Background),
                     opacity(theme.backgroundOpacity));
}

/* All hints in the middle of a line. Returns how wide they are together. */
float MenuObjects::placeHints(const Box &line, const View &view, float size) {
    constexpr uint32_t actionColor = 0xD2D2D2;
    const float iconSize = size * 1.5F;
    const float iconGap = size * 0.35F;
    const float hintGap = size * 1.1F;
    const auto whole = static_cast<int32_t>(size);
    const uint32_t buttonColor = colorOf(view.theme, ColoredPart::RowText);
    const auto font = static_cast<TextFont>(view.theme.rowFont);
    float width = -hintGap;
    for (int32_t i = 0; i < view.hints.count; i++) {
        width += iconSize + iconGap + hints_[i].width + hintGap;
    }
    float x = line.x + ((line.width - width) * 0.5F);
    for (int32_t i = 0; i < view.hints.count; i++) {
        HintObjects &hint = hints_[i];
        const auto &[picture, button, action] = view.hints.list[i];
        const Box icon = {
            .x = x,
            .y = line.y + ((line.height - iconSize) * 0.5F),
            .width = iconSize,
            .height = iconSize,
        };
        const bool hasIcon = hint.icon.show(menu_, picture, icon);
        const bool interaction = isInteraction(view.theme);
        char upperButton[48];
        char upperAction[64];
        const char *buttonText = hasIcon ? "" : button;
        const char *actionText = action;
        if (interaction) {
            upperAscii(upperAction, sizeof upperAction, action);
            actionText = upperAction;
            if (!hasIcon) {
                upperAscii(upperButton, sizeof upperButton, button);
                buttonText = upperButton;
            }
        }
        const TextSpan spans[] = {
            {.text = buttonText, .size = whole, .color = buttonColor, .font = font},
            {.text = hasIcon ? "" : "  ", .size = whole, .color = buttonColor, .font = font},
            {.text = actionText, .size = whole, .color = actionColor, .font = font},
        };
        char html[htmlCapacity];
        TextWriter out(html);
        writeHtmlLine(out, Align::Left, spans);
        const float start = hasIcon ? iconSize + iconGap : 0.0F;
        const Box text = {.x = x + start, .y = line.y, .width = line.width, .height = line.height};
        hint.text.place(html, textLine(text, whole));
        hint.width = hint.text.textWidth();
        x += start + hint.width + hintGap;
    }
    return width;
}

/* One line in the footer, or on a strip of its own. That is as wide as the panel, or as the text at the bottom of the
 * screen. */
void MenuObjects::updateHints(const Panel &panel, const View &view) {
    constexpr float hintSize = 28.0F;
    constexpr float padding = 20.0F;
    for (int32_t i = view.hints.count; i < Hints::most; i++) {
        hints_[i].icon.hide();
        hints_[i].text.setVisible(false);
    }
    if (view.hints.count == 0 || (isInteraction(view.theme) && panel.footer.height <= 0.0F)) {
        return;
    }
    /* The first time finds out how wide the texts are. */
    const float room = panel.hints.width - (2.0F * panel.scale * padding);
    const float size = panel.scale * hintSize;
    placeHints(panel.hints, view, size);
    float width = placeHints(panel.hints, view, size);
    if (width > room) {
        placeHints(panel.hints, view, size * room / width);
        width = placeHints(panel.hints, view, size * room / width);
    }
    if (panel.hintsInside) {
        return;
    }
    Box strip = panel.hints;
    if (view.theme.hints == static_cast<int32_t>(HintPlace::ScreenBottom)) {
        strip.width = width + (2.0F * panel.scale * padding);
        strip.x += (panel.hints.width - strip.width) * 0.5F;
    }
    drawStrip(strip, panel, view.theme);
}

/* Behind a text that stands outside of the panel. */
void MenuObjects::drawStrip(const Box &box, const Panel &panel, const Theme &theme) const {
    if (isInteraction(theme)) {
        sheet_.drawRound(box, 0.0F, 0x000000, 0.92);
        return;
    }
    constexpr double stripAlpha = 0.88; /* the white texts are read against a bright sky too */
    sheet_.drawRound(box, clamp(panel.radius, 0.0F, box.height * 0.5F), colorOf(theme, ColoredPart::Background),
                     stripAlpha);
}

/* The title bar of the categories, with the buttons that go through them at its ends. */
void MenuObjects::updateCategoryButtons(const Panel &panel, const Theme &theme) {
    const float size = panel.content * 46.0F;
    const float padding = panel.scale * paddingLeft;
    const Box &bar = panel.titleBar;
    const Box left = {
        .x = bar.x + padding,
        .y = bar.y + ((bar.height - size) * 0.5F),
        .width = size,
        .height = size,
    };
    const Box right = left.moved(bar.width - size - (2.0F * padding), 0.0F);
    const bool hasLeft = categoryButtons_[0].show(menu_, gfx::ButtonPicture::L1, left);
    const bool hasRight = categoryButtons_[1].show(menu_, gfx::ButtonPicture::R1, right);
    categoriesTitle_.place(panel, theme, hasLeft ? "" : "L1", "Categories", hasRight ? "" : "R1");
}

void MenuObjects::drawBar(const gfx::Shape &shape, const Box &box) const {
    gradient_.place(box);
    shape.drawRound(box, 0.0F, gradient_);
}

/* Along the top and the bottom of a bar. */
void MenuObjects::drawEdges(const gfx::Shape &shape, const Box &box, float thickness) const {
    Box edge = box;
    edge.height = thickness;
    drawBar(shape, edge);
    drawBar(shape, edge.moved(0.0F, box.height - thickness));
}

/* Beside the categories, the footer has the hints and the title bar has bright edges. */
void MenuObjects::drawPageEdges(const Panel &panel, const Theme &theme) const {
    constexpr double edgeAlpha = 0.8;
    useColors(theme, ColoredPart::TitleBarLeft, ColoredPart::TitleBarRight, opacity(theme.barOpacity) * 0.5);
    drawBar(art_.bars, panel.footer);
    useColors(theme, ColoredPart::TitleBarLeft, ColoredPart::TitleBarRight, edgeAlpha);
    drawEdges(art_.bars, panel.titleBar, panel.scale * edgeThickness);
}

void MenuObjects::drawBars(const gfx::Shape &shape, const Panel &panel, const Theme &theme,
                           List<const ViewRow> rows) const {
    if (isInteraction(theme)) {
        shape.clear();
        shape.drawRound(panel.titleBar, 0.0F, 0x000000, 0.96);
        if (panel.footer.height > 0.0F) {
            shape.drawRound(panel.footer, 0.0F, 0x000000, 0.92);
        }
        const float split = panel.scale * 1.5F;
        for (int32_t i = 1; i < panel.rowCount; i++) {
            const Box row = panel.row(i);
            shape.drawRound({.x = panel.frame.x, .y = row.y - (split * 0.5F), .width = panel.frame.width, .height = split},
                            0.0F, 0xFFFFFF, 0.10);
        }
        for (int32_t i = 0; i < rows.size(); i++) {
            if (rows[i].selected) {
                shape.drawRound(panel.row(i), 0.0F, 0xFFFFFF, 0.96);
            }
        }
        return;
    }
    constexpr double edgeAlpha = 0.6;
    const double alpha = opacity(theme.barOpacity);
    shape.clear();
    useColors(theme, ColoredPart::TitleBarLeft, ColoredPart::TitleBarRight, alpha);
    drawBar(shape, panel.titleBar);
    for (int32_t i = 0; i < rows.size(); i++) {
        if (!rows[i].selected) {
            continue;
        }
        const Box row = panel.row(i);
        useColors(theme, ColoredPart::SelectionLeft, ColoredPart::SelectionRight, alpha);
        drawBar(shape, row);
        useColors(theme, ColoredPart::SelectionLeft, ColoredPart::SelectionRight, edgeAlpha);
        drawEdges(shape, row, panel.scale * edgeThickness);
    }
}

void MenuObjects::updateCard(const Panel &panel, const View &view) const {
    cardLayer_.setVisible(view.card);
    cardTexts_[0].setVisible(view.card);
    cardTexts_[1].setVisible(view.card);
    if (!view.card) {
        return;
    }
    const Card card(view.theme, panel);
    cardLayer_.mask().clear();
    cardLayer_.mask().drawRound(card.frame, panel.radius, white);
    cardSheet_.clear();
    cardSheet_.drawRound(card.picture, 0.0F, colorOf(view.theme, ColoredPart::Background), backdropAlpha);
    useColors(view.theme, ColoredPart::TitleBarLeft, ColoredPart::TitleBarRight, opacity(view.theme.barOpacity));

    const char *selected = "";
    for (int32_t i = 0; i < view.rowCount; i++) {
        if (view.rows[i].selected) {
            selected = view.rows[i].label;
        }
    }
    const char *const texts[] = {selected, view.title};
    const Box boxes[] = {card.title, card.caption};
    const int32_t size = fontSize(panel, textSize);
    for (int32_t i = 0; i < count(texts); i++) {
        drawBar(cardSheet_, boxes[i]);
        cardTexts_[i].place(Html(Align::Center, titleSpan(view.theme, texts[i], size)).text(),
                            textLine(boxes[i], size));
    }
}

void updateRows(RowObjects (&objects)[mostRows], const RowPainter &painter, const RowStyle &style,
                List<const ViewRow> rows) {
    for (int32_t i = 0; i < mostRows; i++) {
        if (i >= rows.size()) {
            objects[i].hide();
        } else if (rows[i].section) {
            objects[i].updateHeading(painter, style, i, rows[i]);
        } else {
            objects[i].update(painter, style, i, rows[i]);
        }
    }
}

/* The panel with the first page. Its shapes for the rows join those of the menu. */
void MenuObjects::updateCategories(const Panel &page, const View &view, const RowStyle &style) {
    const List<const ViewRow> rows = {view.categories, view.categoryCount};
    const Panel panel = Panel::ofCategories(view.theme, page, rows.size());
    const bool isShown = rows.size() > 0;
    categoriesArt_.layer.setVisible(isShown);
    if (isShown) {
        drawPanel(panel, categoriesArt_, view.theme);
        showPart(categoriesArt_.header, filled(panel.header, 700.0F, 190.0F), view.theme.showsHeader);
        showPart(categoriesArt_.footer, filled(panel.footer, 700.0F, 65.0F), view.theme.showsFooter);
        drawBars(categoriesArt_.bars, panel, view.theme, rows);
        updateCategoryButtons(panel, view.theme);
    } else {
        categoriesTitle_.hide();
        categoryButtons_[0].hide();
        categoryButtons_[1].hide();
    }
    useColors(view.theme, ColoredPart::ControlsLeft, ColoredPart::ControlsRight, 1.0);
    const RowPainter painter(panel, marks_, gradient_, {.accent = style.value, .arrows = style.value});
    RowStyle quiet = style;
    quiet.value = noteColor;
    updateRows(categories_, painter, quiet, rows);
}

void MenuObjects::updateMenu(const View &view) {
    const Theme &theme = view.theme;
    const List<const ViewRow> rows = {view.rows, view.rowCount};
    const Panel panel(theme, rows.size());
    const bool interaction = isInteraction(theme);
    const RowStyle style = {
        .heading = interaction ? ixHeadingText : colorOf(theme, ColoredPart::HeadingText),
        .label = interaction ? ixRowText : colorOf(theme, ColoredPart::RowText),
        .value = interaction ? ixValueText : colorOf(theme, ColoredPart::ValueText),
        .font = static_cast<TextFont>(theme.rowFont),
        .interaction = interaction,
        .selected = ixSelectedText,
    };
    const bool hasCategories = view.categoryCount > 0;
    clearPanels();
    marks_.clear();
    updateCategories(panel, view, style);

    drawPanel(panel, art_, theme);
    drawBars(art_.bars, panel, theme, rows);
    showPart(art_.header, panel.header, !interaction && theme.showsHeader && !hasCategories);
    showPart(art_.footer, panel.footer, !interaction && theme.showsFooter && !panel.hintsInside && panel.footer.height > 0.0F);
    if (hasCategories) {
        drawPageEdges(panel, theme);
    }
    if (interaction) {
        title_.place(panel, theme, view.title, "", view.position);
    } else {
        title_.place(panel, theme, hasCategories ? "" : view.version, view.title, view.position);
    }
    updateHints(panel, view);
    const Box explained = explanation_.show(view.explanation, panel, theme);
    if (explained.height > 0.0F) {
        drawStrip(explained, panel, theme);
    }
    updateCard(panel, view);

    if (interaction && theme.showsFooter && panel.footer.height > 0.0F) {
        const int32_t size = fontSize(panel, creditSize);
        Box box = panel.footer;
        box.y = panel.hints.y + panel.hints.height;
        box.height = panel.footer.bottom() - box.y;
        box.x += panel.scale * paddingLeft;
        box.width -= panel.scale * (paddingLeft + paddingRight);
        const float lineHeight = box.height * 0.5F;
        const Box first = {.x = box.x, .y = box.y, .width = box.width, .height = lineHeight};
        const Box second = {.x = box.x, .y = box.y + lineHeight, .width = box.width, .height = lineHeight};
        credit_.place(
            Html(Align::Center, {.text = creditText, .size = size, .color = ixCreditText, .font = style.font}).text(),
            textLine(first, size));
        based_.place(
            Html(Align::Center, {.text = basedText, .size = size, .color = ixCreditText, .font = style.font}).text(),
            textLine(second, size));
    } else {
        credit_.setVisible(false);
        based_.setVisible(false);
    }

    if (interaction) {
        gradient_.setColors({.left = 0xFFFFFF, .right = 0xE6E6E6}, 1.0);
    } else {
        useColors(theme, ColoredPart::ControlsLeft, ColoredPart::ControlsRight, 1.0);
    }
    const RowPainter painter(panel, marks_, gradient_,
                             {.accent = interaction ? ixRowText : colorOf(theme, ColoredPart::ControlsLeft),
                              .arrows = style.value,
                              .interaction = interaction});
    if (theme.showsScrollbar) {
        painter.drawScrollbar(view.scroll, view.total);
    }
    updateRows(rows_, painter, style, rows);
    menu_.setVisible(true);
}

void MenuObjects::updateOverlay(const Overlay &overlay) {
    for (int32_t i = 0; i < overlay.count; i++) {
        const auto &[box, html] = overlay.lines[i];
        overlay_[i].place(html, {.x = box.x, .y = box.y, .width = box.width, .height = box.height});
    }
    for (int32_t i = overlay.count; i < overlayUsed_; i++) {
        overlay_[i].setVisible(false);
    }
    if (overlayUsed_ < overlay.count) {
        overlayUsed_ = overlay.count;
    }
}

/* Render-thread state. The view is too large for that thread's stack. */
MenuObjects objects;
View view = {};

/* Shared with the tick. */
Atomic<bool> complete; /* all images were there in the last render */
Atomic<uint32_t> lastRender;

void dropObjects() {
    complete.store(false);
    objects.forget();
    for (const Feature *feature : menuDefinition.features) {
        if (feature->hudGone) {
            feature->hudGone();
        }
    }
}

void renderFeatures() {
    for (const Feature *feature : menuDefinition.features) {
        if (feature->render) {
            feature->render();
        }
    }
}

} // namespace

void resetRendering() {
    gfx::init();
    resetHud();
    dropObjects();
    lastRender.store(0);
}

bool isRenderReady() {
    constexpr uint32_t staleFrames = 30; /* without a HUD render, after which the menu counts as off screen */
    return complete.load() && frameNumber() - lastRender.load() <= staleFrames;
}

void renderMenu(const void *holder) {
    void *movie = holder ? selectHud(holder, dropObjects) : nullptr;
    gfx::setMovie(movie);
    if (!movie || !objects.prepare() || !copyView(view)) {
        return;
    }
    renderFeatures();
    /* The game clears its GFx display list every frame, so everything is set again on every render,
     * not only when it changes. Otherwise it flashes for a single frame and disappears. */
    const bool loaded = objects.loadImages();
    if (loaded) {
        lastRender.store(frameNumber());
        if (!complete.exchange(true)) {
            log("[ol] gfx menu ready");
        }
    }
    objects.updateOverlay(view.overlay);
    if (!view.menuOpen || !loaded || isGamePaused()) {
        objects.hideMenu();
        return;
    }
    objects.updateMenu(view);
    if (view.hasPicture) {
        restorePreview(view.picture);
    }
}

} // namespace ol
