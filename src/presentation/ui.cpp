#include "ui.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <unistd.h>
#endif

namespace ui {

namespace {

struct Color {
    std::uint8_t r;
    std::uint8_t g;
    std::uint8_t b;
};

bool operator==(const Color& a, const Color& b) {
    return a.r == b.r && a.g == b.g && a.b == b.b;
}

bool operator!=(const Color& a, const Color& b) {
    return !(a == b);
}

const Color BG_DARK          = { 5,   3,  10 };   // #05030A
const Color PURPLE_PRIMARY   = { 138, 43, 226 };  // #8A2BE2
const Color PURPLE_ACCENT    = { 123, 47, 247 };  // #7B2FF7
const Color PURPLE_MENU_HDR  = { 168, 85, 247 };  // #A855F7
const Color PURPLE_MID       = { 91,  33, 182 };  // #5B21B6
const Color PURPLE_DIM       = { 59,  7,  100 };  // #3B0764
const Color PURPLE_FAINT     = { 34,  10, 68  };  // #220A44
const Color LAVENDER         = { 217, 204, 255 }; // #D9CCFF
const Color TITLE_TOP        = { 243, 236, 255 }; // #F3ECFF
const Color TITLE_BOT        = { 139, 92, 246 };  // #8B5CF6
const Color NEON_GREEN       = { 34,  255, 58 };  // #22FF3A
const Color WHITE_TEXT       = { 243, 236, 255 }; // #F3ECFF
const Color DOT_RED          = { 255, 95,  86 };  // #FF5F56
const Color DOT_YELLOW       = { 255, 189, 46 };  // #FFBD2E
const Color DOT_GREEN        = { 39,  201, 63 };  // #27C93F
const Color ERR_RED          = { 255, 85,  85 };  // #FF5555

const int DESIGN_WIDTH  = 120;
const int DESIGN_HEIGHT = 35;

Color lerp(const Color& c1, const Color& c2, double t) {
    if (t < 0.0) {
        t = 0.0;
    } else if (t > 1.0) {
        t = 1.0;
    }
    std::uint8_t r = static_cast<std::uint8_t>(c1.r + (c2.r - c1.r) * t + 0.5);
    std::uint8_t g = static_cast<std::uint8_t>(c1.g + (c2.g - c1.g) * t + 0.5);
    std::uint8_t b = static_cast<std::uint8_t>(c1.b + (c2.b - c1.b) * t + 0.5);
    return Color{ r, g, b };
}

std::vector<std::string> splitUtf8Codepoints(const std::string& text) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < text.size()) {
        unsigned char lead = static_cast<unsigned char>(text[i]);
        std::size_t seqLen = 1;
        if ((lead & 0x80) == 0x00) {
            seqLen = 1;
        } else if ((lead & 0xE0) == 0xC0) {
            seqLen = 2;
        } else if ((lead & 0xF0) == 0xE0) {
            seqLen = 3;
        } else if ((lead & 0xF8) == 0xF0) {
            seqLen = 4;
        }
        if (i + seqLen > text.size()) {
            seqLen = text.size() - i;
        }
        out.push_back(text.substr(i, seqLen));
        i += seqLen;
    }
    return out;
}

struct Cell {
    std::string utf8;
    Color fg;
    Color bg;
    bool bold;
    bool italic;
};

class Canvas {
private:
    int width;
    int height;
    std::vector<Cell> cells;

public:
    Canvas(int w, int h, const Color& bg)
        : width(w), height(h), cells(static_cast<std::size_t>(w * h), Cell{ " ", LAVENDER, bg, false, false }) {
    }

    int getWidth() const { return width; }
    int getHeight() const { return height; }

    void clear(const Color& bg) {
        Cell blank{ " ", LAVENDER, bg, false, false };
        for (std::size_t i = 0; i < cells.size(); ++i) {
            cells[i] = blank;
        }
    }

    void setCell(int x, int y, const std::string& utf8, const Color& fg, const Color& bg,
                 bool bold = false, bool italic = false) {
        if (x < 0 || x >= width || y < 0 || y >= height) {
            return;
        }
        Cell& c = cells[static_cast<std::size_t>(y * width + x)];
        c.utf8 = utf8.empty() ? " " : utf8;
        c.fg = fg;
        c.bg = bg;
        c.bold = bold;
        c.italic = italic;
    }

    void drawText(int x, int y, const std::string& utf8Text, const Color& fg, const Color& bg,
                  bool bold = false, bool italic = false) {
        std::vector<std::string> glyphs = splitUtf8Codepoints(utf8Text);
        for (std::size_t i = 0; i < glyphs.size(); ++i) {
            setCell(x + static_cast<int>(i), y, glyphs[i], fg, bg, bold, italic);
        }
    }

    void drawHLine(int x1, int x2, int y, const std::string& ch, const Color& fg, const Color& bg) {
        if (x1 > x2) {
            int tmp = x1;
            x1 = x2;
            x2 = tmp;
        }
        for (int x = x1; x <= x2; ++x) {
            setCell(x, y, ch, fg, bg);
        }
    }

    void drawVLine(int x, int y1, int y2, const std::string& ch, const Color& fg, const Color& bg) {
        if (y1 > y2) {
            int tmp = y1;
            y1 = y2;
            y2 = tmp;
        }
        for (int y = y1; y <= y2; ++y) {
            setCell(x, y, ch, fg, bg);
        }
    }

    void drawBox(int x1, int y1, int x2, int y2, const Color& fg, const Color& bg) {
        if (x2 <= x1 || y2 <= y1) {
            return;
        }
        setCell(x1, y1, "┌", fg, bg);
        setCell(x2, y1, "┐", fg, bg);
        setCell(x1, y2, "└", fg, bg);
        setCell(x2, y2, "┘", fg, bg);
        drawHLine(x1 + 1, x2 - 1, y1, "─", fg, bg);
        drawHLine(x1 + 1, x2 - 1, y2, "─", fg, bg);
        drawVLine(x1, y1 + 1, y2 - 1, "│", fg, bg);
        drawVLine(x2, y1 + 1, y2 - 1, "│", fg, bg);
    }

    std::string buildAnsiFrame(bool clearWholeScreen) const {
        std::string frame;
        frame.reserve(static_cast<std::size_t>(width * height * 24));

        if (clearWholeScreen) {
            frame += "\033[?25l\033[48;2;5;3;10m\033[2J\033[H";
        }

        Color curFg{ 255, 255, 255 };
        Color curBg{ 0, 0, 0 };
        bool curBold = false;
        bool curItalic = false;
        bool firstCell = true;

        for (int y = 0; y < height; ++y) {
            std::ostringstream pos;
            pos << "\033[" << (y + 1) << ";1H";
            frame += pos.str();

            for (int x = 0; x < width; ++x) {
                const Cell& c = cells[static_cast<std::size_t>(y * width + x)];

                if (firstCell || c.bold != curBold || c.italic != curItalic) {
                    frame += "\033[0m";
                    if (c.bold) {
                        frame += "\033[1m";
                    }
                    if (c.italic) {
                        frame += "\033[3m";
                    }
                    curBold = c.bold;
                    curItalic = c.italic;
                    firstCell = true; // force fg/bg re-emit after SGR 0 reset
                }

                if (firstCell || c.fg != curFg) {
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "\033[38;2;%u;%u;%um",
                                  static_cast<unsigned int>(c.fg.r),
                                  static_cast<unsigned int>(c.fg.g),
                                  static_cast<unsigned int>(c.fg.b));
                    frame += buf;
                    curFg = c.fg;
                }

                if (firstCell || c.bg != curBg) {
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "\033[48;2;%u;%u;%um",
                                  static_cast<unsigned int>(c.bg.r),
                                  static_cast<unsigned int>(c.bg.g),
                                  static_cast<unsigned int>(c.bg.b));
                    frame += buf;
                    curBg = c.bg;
                }

                firstCell = false;
                frame += c.utf8;
            }
        }

        frame += "\033[0m";
        return frame;
    }
};

struct TermSize {
    int cols;
    int rows;
    bool isTty;
};

void initTerminalPlatform() {
    static bool initialized = false;
    if (initialized) {
        return;
    }
    initialized = true;
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE && hOut != NULL) {
        DWORD mode = 0;
        if (GetConsoleMode(hOut, &mode)) {
            mode |= 0x0004; // ENABLE_VIRTUAL_TERMINAL_PROCESSING
            SetConsoleMode(hOut, mode);
        }
    }
#endif
}

TermSize queryTerminalSize() {
    TermSize ts{ DESIGN_WIDTH, DESIGN_HEIGHT, false };
#ifdef _WIN32
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (hOut != INVALID_HANDLE_VALUE && hOut != NULL && GetConsoleScreenBufferInfo(hOut, &csbi)) {
        ts.cols = static_cast<int>(csbi.srWindow.Right - csbi.srWindow.Left + 1);
        ts.rows = static_cast<int>(csbi.srWindow.Bottom - csbi.srWindow.Top + 1);
        ts.isTty = (_isatty(_fileno(stdin)) != 0);
    }
#else
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        ts.cols = static_cast<int>(ws.ws_col);
        ts.rows = static_cast<int>(ws.ws_row);
        ts.isTty = (isatty(STDIN_FILENO) != 0);
    }
#endif
    return ts;
}

// Persistent layout coordinates computed during render_banner / render_main_menu
BannerInfo gCachedBannerInfo;
bool gHasBanner = false;
int gOffsetX = 0;
int gOffsetY = 0;
int gLastTermCols = DESIGN_WIDTH;
int gLastTermRows = DESIGN_HEIGHT;
int gPromptRow1Based = 30;
int gPromptCol1Based = 29;
bool gCompactFallback = false;

void drawHeaderWave(Canvas& canvas, int ox, int oy) {
    // Faint purple wave/dot mesh on far-left and far-right edges of header
    const char* leftWave[5] = {
        "░·        ",
        "▒░·       ",
        "░▒░·      ",
        "·░▒░·     ",
        " ░▒░·     "
    };
    for (int r = 0; r < 5; ++r) {
        std::vector<std::string> glyphs = splitUtf8Codepoints(leftWave[r]);
        for (std::size_t c = 0; c < glyphs.size(); ++c) {
            if (glyphs[c] != " ") {
                Color col = lerp(PURPLE_FAINT, PURPLE_DIM, static_cast<double>(r) / 4.0);
                canvas.setCell(ox + 2 + static_cast<int>(c), oy + 9 + r, glyphs[c], col, BG_DARK);
            }
        }
    }

    const char* rightWave[7] = {
        "      ·░▒░ ",
        "    ·░▒░▒░ ",
        "  ·░▒░▒▓▒░ ",
        " ·░▒░▒▓▒░  ",
        "·░▒░▒▓▒░   ",
        " ░▒▓▒░·    ",
        "  ░▒░·     "
    };
    for (int r = 0; r < 7; ++r) {
        std::vector<std::string> glyphs = splitUtf8Codepoints(rightWave[r]);
        for (std::size_t c = 0; c < glyphs.size(); ++c) {
            if (glyphs[c] != " ") {
                double t = static_cast<double>(c) / static_cast<double>(glyphs.size());
                Color col = lerp(PURPLE_FAINT, PURPLE_MID, t * 0.65);
                canvas.setCell(ox + 108 + static_cast<int>(c), oy + 7 + r, glyphs[c], col, BG_DARK);
            }
        }
    }
}

void drawMenuWave(Canvas& canvas, int ox, int oy) {
    // Subtle mesh accent in bottom-right of main menu panel
    const char* menuWave[4] = {
        "         ·░▒░  ",
        "      ·░▒░▒░   ",
        "   ·░▒░▒░·     ",
        " ·░▒░·         "
    };
    for (int r = 0; r < 4; ++r) {
        std::vector<std::string> glyphs = splitUtf8Codepoints(menuWave[r]);
        for (std::size_t c = 0; c < glyphs.size(); ++c) {
            if (glyphs[c] != " ") {
                canvas.setCell(ox + 103 + static_cast<int>(c), oy + 22 + r, glyphs[c], PURPLE_FAINT, BG_DARK);
            }
        }
    }
}

void drawShieldLogo(Canvas& canvas, int ox, int oy) {
    // Shield centered around ox + 16, oy + 3 .. oy + 13
    const char* shieldRows[9] = {
        "       ⣀▄▄████▄▄⣀       ",
        "    ⣠██▓▓▓▓▓▓▓▓▓▓██⣄    ",
        "   ██▓▓▓░░░░░░░░░░▓▓▓██   ",
        "   ██▓▓░░░░░░░▄███░▓▓██   ",
        "   ██▓▓░░░▄██░██▀░░▓▓██   ",
        "    ██▓▓░░▀████▀░░▓▓██    ",
        "     ██▓▓▓░░░░░░▓▓▓██     ",
        "       ▀██▓▓▓▓▓▓██▀       ",
        "         ▀██████▀         "
    };

    const Color shieldRimTop    = TITLE_TOP;
    const Color shieldRimBot    = PURPLE_ACCENT;
    const Color shieldBody      = PURPLE_MID;
    const Color shieldInterior  = Color{ 28, 12, 58 };

    for (int r = 0; r < 9; ++r) {
        std::vector<std::string> glyphs = splitUtf8Codepoints(shieldRows[r]);
        double vt = static_cast<double>(r) / 8.0;
        Color rimColor = lerp(shieldRimTop, shieldRimBot, vt);

        for (std::size_t c = 0; c < glyphs.size(); ++c) {
            const std::string& g = glyphs[c];
            if (g == " ") {
                continue;
            }
            int gx = ox + 3 + static_cast<int>(c);
            int gy = oy + 3 + r;

            // Distinguish checkmark interior glyphs vs rim glyphs
            bool isCheckmark = (r >= 3 && r <= 5 && c >= 10 && c <= 17 && (g == "█" || g == "▄" || g == "▀"));
            if (isCheckmark) {
                canvas.setCell(gx, gy, g, TITLE_TOP, shieldInterior, true);
            } else if (g == "░") {
                canvas.setCell(gx, gy, "░", PURPLE_DIM, shieldInterior);
            } else if (g == "▓") {
                canvas.setCell(gx, gy, "▓", shieldBody, shieldInterior);
            } else {
                canvas.setCell(gx, gy, g, rimColor, BG_DARK, true);
            }
        }
    }

    // Concentric elliptical rings and glowing base directly underneath the shield
    canvas.drawText(ox + 9,  oy + 11, "░▒▓", PURPLE_ACCENT, BG_DARK);
    canvas.drawText(ox + 12, oy + 11, "▀██████▀", TITLE_TOP, BG_DARK, true);
    canvas.drawText(ox + 20, oy + 11, "▓▒░", PURPLE_ACCENT, BG_DARK);

    canvas.drawText(ox + 6, oy + 12, "·─══░▒▓", PURPLE_MID, BG_DARK);
    canvas.drawText(ox + 13, oy + 12, "██████", TITLE_TOP, BG_DARK, true);
    canvas.drawText(ox + 19, oy + 12, "▓▒░══─·", PURPLE_MID, BG_DARK);

    canvas.drawText(ox + 3, oy + 13, "·──════░░░░", PURPLE_DIM, BG_DARK);
    canvas.drawText(ox + 14, oy + 13, "▒▒▒▒", PURPLE_ACCENT, BG_DARK);
    canvas.drawText(ox + 18, oy + 13, "░░░░════──·", PURPLE_DIM, BG_DARK);
}

void drawHeaderPanel(Canvas& canvas, int ox, int oy, const BannerInfo& info, bool compact30) {
    // 1. Chamfered / notched outer header frame
    canvas.setCell(ox + 0, oy + 0, "◢", PURPLE_PRIMARY, BG_DARK);
    canvas.drawHLine(ox + 1, ox + 23, oy + 0, "━", PURPLE_PRIMARY, BG_DARK);
    canvas.setCell(ox + 24, oy + 0, "◣", PURPLE_PRIMARY, BG_DARK);

    // Notched top center step down to oy + 1
    canvas.setCell(ox + 25, oy + 1, "╲", PURPLE_PRIMARY, BG_DARK);
    canvas.drawHLine(ox + 26, ox + 90, oy + 1, "─", PURPLE_ACCENT, BG_DARK);
    canvas.setCell(ox + 91, oy + 1, "╱", PURPLE_PRIMARY, BG_DARK);

    // Top-right tab back at oy + 0
    canvas.setCell(ox + 92, oy + 0, "◢", PURPLE_PRIMARY, BG_DARK);
    canvas.drawHLine(ox + 93, ox + 118, oy + 0, "━", PURPLE_PRIMARY, BG_DARK);
    canvas.setCell(ox + 119, oy + 0, "◣", PURPLE_PRIMARY, BG_DARK);

    // Left and right vertical outer walls
    int bottomWallRow = compact30 ? 13 : 13;
    canvas.drawVLine(ox + 0, oy + 1, oy + bottomWallRow, "│", PURPLE_PRIMARY, BG_DARK);
    canvas.drawVLine(ox + 119, oy + 1, oy + bottomWallRow, "│", PURPLE_PRIMARY, BG_DARK);

    // Bottom edge with notched center drop
    if (compact30) {
        canvas.setCell(ox + 0, oy + 14, "◥", PURPLE_PRIMARY, BG_DARK);
        canvas.drawHLine(ox + 1, ox + 19, oy + 14, "─", PURPLE_PRIMARY, BG_DARK);
        canvas.setCell(ox + 20, oy + 14, "╲", PURPLE_PRIMARY, BG_DARK);
        canvas.drawHLine(ox + 21, ox + 98, oy + 14, "─", PURPLE_ACCENT, BG_DARK);
        canvas.setCell(ox + 99, oy + 14, "╱", PURPLE_PRIMARY, BG_DARK);
        canvas.drawHLine(ox + 100, ox + 118, oy + 14, "─", PURPLE_PRIMARY, BG_DARK);
        canvas.setCell(ox + 119, oy + 14, "◤", PURPLE_PRIMARY, BG_DARK);
    } else {
        canvas.setCell(ox + 0, oy + 14, "◥", PURPLE_PRIMARY, BG_DARK);
        canvas.drawHLine(ox + 1, ox + 19, oy + 14, "─", PURPLE_PRIMARY, BG_DARK);
        canvas.setCell(ox + 20, oy + 14, "╲", PURPLE_PRIMARY, BG_DARK);
        canvas.drawHLine(ox + 21, ox + 98, oy + 15, "─", PURPLE_ACCENT, BG_DARK);
        canvas.setCell(ox + 99, oy + 14, "╱", PURPLE_PRIMARY, BG_DARK);
        canvas.drawHLine(ox + 100, ox + 118, oy + 14, "─", PURPLE_PRIMARY, BG_DARK);
        canvas.setCell(ox + 119, oy + 14, "◤", PURPLE_PRIMARY, BG_DARK);
    }

    // Thin underline beneath top-left dots and top-right version badge
    canvas.drawHLine(ox + 1, ox + 24, oy + 2, "─", PURPLE_DIM, BG_DARK);
    canvas.drawHLine(ox + 92, ox + 118, oy + 2, "─", PURPLE_DIM, BG_DARK);

    // 2. Top-left 3 macOS-style dots
    canvas.setCell(ox + 4, oy + 1, "●", DOT_RED, BG_DARK);
    canvas.setCell(ox + 7, oy + 1, "●", DOT_YELLOW, BG_DARK);
    canvas.setCell(ox + 10, oy + 1, "●", DOT_GREEN, BG_DARK);

    // 3. Top-right slashes + dynamic "ALLCLEAR <version>"
    std::string verText = "ALLCLEAR " + info.version;
    int verStartX = ox + 117 - static_cast<int>(verText.size());
    canvas.drawText(verStartX - 5, oy + 1, "///", PURPLE_PRIMARY, BG_DARK, true);
    canvas.drawText(verStartX, oy + 1, verText, LAVENDER, BG_DARK);

    // 4. Faint purple wave/dot edges (behind text) + shield logo + vertical separator
    drawHeaderWave(canvas, ox, oy);
    drawShieldLogo(canvas, ox, oy);
    canvas.drawVLine(ox + 32, oy + 3, oy + 13, "│", PURPLE_MID, BG_DARK);

    // 5. Huge wide-letter-spaced block title "A L L C L E A R" with vertical gradient
    const char* titleRows[6] = {
        " ▄███▄    ██        ██         ▄█████   ██        ███████    ▄███▄    ██████▄",
        "██▀ ▀██   ██        ██        ██▀       ██        ██        ██▀ ▀██   ██   ██",
        "███████   ██        ██        ██        ██        █████▀    ███████   ██████▀",
        "██   ██   ██        ██        ██        ██        ██        ██   ██   ██  ▀██",
        "██   ██   ██        ██        ██▄       ██        ██        ██   ██   ██   ██",
        "██   ██   ███████   ███████    ▀█████   ███████   ███████   ██   ██   ██   ██"
    };
    for (int r = 0; r < 6; ++r) {
        double t = static_cast<double>(r) / 5.0;
        Color rowColor = lerp(TITLE_TOP, TITLE_BOT, t);
        canvas.drawText(ox + 37, oy + 3 + r, titleRows[r], rowColor, BG_DARK, true);
    }

    // 6. Subtitle flanked by horizontal purple lines
    canvas.drawHLine(ox + 40, ox + 60, oy + 10, "─", PURPLE_MID, BG_DARK);
    canvas.drawText(ox + 62, oy + 10, "Malware & Virus Scanner", LAVENDER, BG_DARK);
    canvas.drawHLine(ox + 87, ox + 109, oy + 10, "─", PURPLE_MID, BG_DARK);

    // 7. Dynamic bottom status bar
    std::string sigVal = std::to_string(info.signatures);
    std::string vtVal = info.vt_online ? "[ONLINE]" : "[OFFLINE]";
    Color vtColor = info.vt_online ? NEON_GREEN : DOT_RED;
    std::string vaultDisplay = info.vault_path;
    if (vaultDisplay.size() > 24) {
        vaultDisplay = "..." + vaultDisplay.substr(vaultDisplay.size() - 21);
    }

    int sx = ox + 37;
    int sy = oy + 12;
    canvas.setCell(sx, sy, "●", PURPLE_PRIMARY, BG_DARK);
    sx += 2;
    canvas.drawText(sx, sy, "Signatures: ", LAVENDER, BG_DARK);
    sx += 12;
    canvas.drawText(sx, sy, sigVal, NEON_GREEN, BG_DARK, true);
    sx += static_cast<int>(sigVal.size());

    canvas.drawText(sx, sy, "  │  ", PURPLE_MID, BG_DARK);
    sx += 5;

    canvas.setCell(sx, sy, "●", PURPLE_PRIMARY, BG_DARK);
    sx += 2;
    canvas.drawText(sx, sy, "VirusTotal: ", LAVENDER, BG_DARK);
    sx += 12;
    canvas.drawText(sx, sy, vtVal, vtColor, BG_DARK, true);
    sx += static_cast<int>(vtVal.size());

    canvas.drawText(sx, sy, "  │  ", PURPLE_MID, BG_DARK);
    sx += 5;

    canvas.setCell(sx, sy, "●", PURPLE_PRIMARY, BG_DARK);
    sx += 2;
    canvas.drawText(sx, sy, "Vault: ", LAVENDER, BG_DARK);
    sx += 7;
    canvas.drawText(sx, sy, vaultDisplay, LAVENDER, BG_DARK);
}

void drawMainMenuPanel(Canvas& canvas, int ox, int oy, bool compact30) {
    int mTop = compact30 ? (oy + 15) : (oy + 17);
    int mBot = compact30 ? (oy + 23) : (oy + 26);
    int promptY = compact30 ? (oy + 25) : (oy + 29);
    int footerTopY = compact30 ? (oy + 27) : (oy + 32);

    // Top-left notched tab containing "»  MAIN MENU"
    canvas.setCell(ox + 0, mTop, "◢", PURPLE_PRIMARY, BG_DARK);
    canvas.drawHLine(ox + 1, ox + 33, mTop, "━", PURPLE_PRIMARY, BG_DARK);
    canvas.setCell(ox + 34, mTop, "◣", PURPLE_PRIMARY, BG_DARK);

    canvas.setCell(ox + 35, mTop + 1, "╲", PURPLE_PRIMARY, BG_DARK);
    canvas.drawHLine(ox + 36, ox + 118, mTop + 1, "─", PURPLE_ACCENT, BG_DARK);
    canvas.setCell(ox + 119, mTop + 1, "◣", PURPLE_PRIMARY, BG_DARK);

    canvas.drawVLine(ox + 0, mTop + 1, mBot - 1, "│", PURPLE_PRIMARY, BG_DARK);
    canvas.drawVLine(ox + 119, mTop + 2, mBot - 1, "│", PURPLE_PRIMARY, BG_DARK);

    canvas.setCell(ox + 0, mBot, "◥", PURPLE_PRIMARY, BG_DARK);
    canvas.drawHLine(ox + 1, ox + 118, mBot, "─", PURPLE_ACCENT, BG_DARK);
    canvas.setCell(ox + 119, mBot, "◤", PURPLE_PRIMARY, BG_DARK);

    // Subtle mesh accent in bottom-right of main menu panel
    const char* menuWave[4] = {
        "         ·░▒░  ",
        "      ·░▒░▒░   ",
        "   ·░▒░▒░·     ",
        " ·░▒░·         "
    };
    for (int r = 0; r < 4; ++r) {
        std::vector<std::string> glyphs = splitUtf8Codepoints(menuWave[r]);
        for (std::size_t c = 0; c < glyphs.size(); ++c) {
            if (glyphs[c] != " ") {
                canvas.setCell(ox + 103 + static_cast<int>(c), mTop + 4 + r, glyphs[c], PURPLE_FAINT, BG_DARK);
            }
        }
    }

    // Tab title and thin horizontal underline
    canvas.drawText(ox + 5, mTop + 1, "»", PURPLE_PRIMARY, BG_DARK, true);
    canvas.drawText(ox + 8, mTop + 1, "MAIN MENU", PURPLE_MENU_HDR, BG_DARK, true);
    canvas.drawHLine(ox + 3, ox + 34, mTop + 2, "─", PURPLE_DIM, BG_DARK);

    // Center vertical divider between menu columns
    canvas.drawVLine(ox + 56, mTop + 3, mBot - 1, "│", PURPLE_MID, BG_DARK);

    const char* numbers[4] = { "[1]", "[2]", "[3]", "[4]" };
    const char* labels[4] = {
        "Scan a File",
        "Scan History & Override",
        "Threat Intel & Settings",
        "Exit AllClear"
    };
    const char* descriptions[4] = {
        "Deep heuristic + SHA-256 + VT check",
        "Review past scans or flip verdict",
        "Signatures, rules, VT key, Explorer",
        "Close the safety checkpoint"
    };

    int itemsStartY = compact30 ? (mTop + 3) : (mTop + 4);
    for (int i = 0; i < 4; ++i) {
        int rowY = itemsStartY + i;
        canvas.drawText(ox + 7, rowY, numbers[i], NEON_GREEN, BG_DARK, true);
        canvas.drawText(ox + 12, rowY, labels[i], WHITE_TEXT, BG_DARK);
        canvas.drawText(ox + 60, rowY, descriptions[i], LAVENDER, BG_DARK);
    }

    // Prompt line
    canvas.drawText(ox + 2, promptY, "❯", PURPLE_PRIMARY, BG_DARK, true);
    canvas.drawText(ox + 4, promptY, "Select an option [1-4]: ", WHITE_TEXT, BG_DARK);
    canvas.setCell(ox + 28, promptY, "█", PURPLE_PRIMARY, BG_DARK);

    gPromptRow1Based = promptY + 1;
    gPromptCol1Based = ox + 29;

    // Footer: bottom-left slanted stripes + line; bottom-right angled italic tab
    canvas.drawHLine(ox + 0, ox + 22, footerTopY + 1, "─", PURPLE_MID, BG_DARK);
    canvas.setCell(ox + 23, footerTopY + 1, "╲", PURPLE_MID, BG_DARK);
    canvas.drawHLine(ox + 24, ox + 84, footerTopY + 2, "─", PURPLE_MID, BG_DARK);

    canvas.drawText(ox + 2, footerTopY + 2, "/////", PURPLE_PRIMARY, BG_DARK, true);

    canvas.setCell(ox + 85, footerTopY + 1, "╱", PURPLE_ACCENT, BG_DARK);
    canvas.drawHLine(ox + 86, ox + 118, footerTopY, "─", PURPLE_ACCENT, BG_DARK);
    canvas.setCell(ox + 119, footerTopY, "◣", PURPLE_ACCENT, BG_DARK);
    canvas.setCell(ox + 119, footerTopY + 1, "│", PURPLE_ACCENT, BG_DARK);
    canvas.drawHLine(ox + 85, ox + 118, footerTopY + 2, "─", PURPLE_ACCENT, BG_DARK);
    canvas.setCell(ox + 119, footerTopY + 2, "◤", PURPLE_ACCENT, BG_DARK);
    canvas.drawText(ox + 89, footerTopY + 1, "Scan • Detect • Eliminate", PURPLE_PRIMARY, BG_DARK, false, true);
}

void drawCompactBanner(Canvas& canvas, int cols, const BannerInfo& info) {
    int boxW = (cols >= 40) ? cols : 40;
    canvas.drawBox(0, 0, boxW - 1, 5, PURPLE_PRIMARY, BG_DARK);
    canvas.setCell(2, 1, "●", DOT_RED, BG_DARK);
    canvas.setCell(4, 1, "●", DOT_YELLOW, BG_DARK);
    canvas.setCell(6, 1, "●", DOT_GREEN, BG_DARK);
    canvas.drawText(9, 1, "ALLCLEAR " + info.version + "  |  Malware & Virus Scanner", TITLE_TOP, BG_DARK, true);

    std::string vtText = info.vt_online ? "[ONLINE]" : "[OFFLINE]";
    Color vtCol = info.vt_online ? NEON_GREEN : DOT_RED;
    canvas.drawText(2, 3, "● Signatures: ", LAVENDER, BG_DARK);
    std::string sigStr = std::to_string(info.signatures);
    canvas.drawText(16, 3, sigStr, NEON_GREEN, BG_DARK, true);
    int cx = 16 + static_cast<int>(sigStr.size());
    canvas.drawText(cx, 3, "  |  VirusTotal: ", LAVENDER, BG_DARK);
    cx += 17;
    canvas.drawText(cx, 3, vtText, vtCol, BG_DARK, true);
    if (boxW >= 78) {
        cx += static_cast<int>(vtText.size());
        std::string vpath = info.vault_path;
        int avail = boxW - cx - 12;
        if (avail > 6 && static_cast<int>(vpath.size()) > avail) {
            vpath = "..." + vpath.substr(vpath.size() - static_cast<std::size_t>(avail - 3));
        }
        if (avail > 6) {
            canvas.drawText(cx, 3, "  |  Vault: " + vpath, LAVENDER, BG_DARK);
        }
    }
}

void drawCompactMenu(Canvas& canvas, int cols, int rows) {
    int boxW = (cols >= 40) ? cols : 40;
    int mTop = 6;
    int mBot = (rows >= 18) ? 14 : (rows - 4);
    if (mBot < mTop + 5) {
        mBot = mTop + 5;
    }
    canvas.drawBox(0, mTop, boxW - 1, mBot, PURPLE_PRIMARY, BG_DARK);
    canvas.drawText(2, mTop + 1, "» MAIN MENU", PURPLE_MENU_HDR, BG_DARK, true);

    const char* numbers[4] = { "[1]", "[2]", "[3]", "[4]" };
    const char* labels[4] = {
        "Scan a File",
        "Scan History & Override",
        "Threat Intel & Settings",
        "Exit AllClear"
    };
    const char* descs[4] = {
        "Heuristic + SHA-256 + VT",
        "Review scans or flip verdict",
        "Signatures, rules, VT, Explorer",
        "Close AllClear"
    };

    for (int i = 0; i < 4; ++i) {
        int y = mTop + 2 + i;
        if (y >= mBot) {
            break;
        }
        canvas.drawText(3, y, numbers[i], NEON_GREEN, BG_DARK, true);
        canvas.drawText(7, y, labels[i], WHITE_TEXT, BG_DARK);
        if (boxW >= 76) {
            canvas.drawText(34, y, descs[i], LAVENDER, BG_DARK);
        }
    }

    int promptY = mBot + 2;
    canvas.drawText(1, promptY, "❯", PURPLE_PRIMARY, BG_DARK, true);
    canvas.drawText(3, promptY, "Select an option [1-4]: ", WHITE_TEXT, BG_DARK);
    canvas.setCell(27, promptY, "█", PURPLE_PRIMARY, BG_DARK);
    gPromptRow1Based = promptY + 1;
    gPromptCol1Based = 28;
}

void writeBuffered(const std::string& data) {
    std::cout << data << std::flush;
}

} // namespace

void render_banner(const BannerInfo& info) {
    initTerminalPlatform();
    gCachedBannerInfo = info;
    gHasBanner = true;

    TermSize ts = queryTerminalSize();
    gLastTermCols = ts.cols;
    gLastTermRows = ts.rows;

    if (ts.isTty && (ts.cols < DESIGN_WIDTH || ts.rows < 30)) {
        gCompactFallback = true;
        int w = (ts.cols >= 40) ? ts.cols : 40;
        int h = (ts.rows >= 16) ? ts.rows : 16;
        Canvas canvas(w, h, BG_DARK);
        drawCompactBanner(canvas, w, info);
        std::string frame = canvas.buildAnsiFrame(true);
        frame += "\033[7;1H\033[?25h";
        writeBuffered(frame);
        return;
    }

    gCompactFallback = false;
    bool compact30 = (ts.rows < DESIGN_HEIGHT);
    int layoutH = compact30 ? 30 : DESIGN_HEIGHT;
    int renderCols = (ts.cols >= DESIGN_WIDTH) ? ts.cols : DESIGN_WIDTH;
    int renderRows = (ts.rows >= layoutH) ? ts.rows : layoutH;
    gOffsetX = (renderCols - DESIGN_WIDTH) / 2;
    gOffsetY = (renderRows - layoutH) / 2;

    Canvas canvas(renderCols, renderRows, BG_DARK);
    drawHeaderPanel(canvas, gOffsetX, gOffsetY, info, compact30);
    std::string frame = canvas.buildAnsiFrame(true);
    std::ostringstream cursorAfter;
    cursorAfter << "\033[" << (gOffsetY + (compact30 ? 16 : 17)) << ";1H\033[?25h";
    frame += cursorAfter.str();
    writeBuffered(frame);
}

void render_main_menu() {
    initTerminalPlatform();
    TermSize ts = queryTerminalSize();
    gLastTermCols = ts.cols;
    gLastTermRows = ts.rows;

    BannerInfo activeInfo = gHasBanner ? gCachedBannerInfo : BannerInfo{};

    if (ts.isTty && (ts.cols < DESIGN_WIDTH || ts.rows < 30)) {
        gCompactFallback = true;
        int w = (ts.cols >= 40) ? ts.cols : 40;
        int h = (ts.rows >= 18) ? ts.rows : 18;
        Canvas canvas(w, h, BG_DARK);
        drawCompactBanner(canvas, w, activeInfo);
        drawCompactMenu(canvas, w, h);
        std::string frame = canvas.buildAnsiFrame(true);
        std::ostringstream cursorPos;
        cursorPos << "\033[" << gPromptRow1Based << ";" << gPromptCol1Based << "H"
                  << "\033[38;2;243;236;255m\033[48;2;5;3;10m\033[?25h";
        frame += cursorPos.str();
        writeBuffered(frame);
        return;
    }

    gCompactFallback = false;
    bool compact30 = (ts.rows < DESIGN_HEIGHT);
    int layoutH = compact30 ? 30 : DESIGN_HEIGHT;
    int renderCols = (ts.cols >= DESIGN_WIDTH) ? ts.cols : DESIGN_WIDTH;
    int renderRows = (ts.rows >= layoutH) ? ts.rows : layoutH;
    gOffsetX = (renderCols - DESIGN_WIDTH) / 2;
    gOffsetY = (renderRows - layoutH) / 2;

    Canvas canvas(renderCols, renderRows, BG_DARK);
    drawHeaderPanel(canvas, gOffsetX, gOffsetY, activeInfo, compact30);
    drawMainMenuPanel(canvas, gOffsetX, gOffsetY, compact30);

    std::string frame = canvas.buildAnsiFrame(true);
    std::ostringstream cursorPos;
    cursorPos << "\033[" << gPromptRow1Based << ";" << gPromptCol1Based << "H"
              << "\033[38;2;243;236;255m\033[48;2;5;3;10m\033[?25h";
    frame += cursorPos.str();

    writeBuffered(frame);
}

int prompt_choice() {
    initTerminalPlatform();

    while (true) {
        std::string line;
        if (!std::getline(std::cin, line)) {
            std::cout << "\033[0m" << std::flush;
            return 4;
        }

        // Trim whitespace
        std::size_t start = 0;
        while (start < line.size() && (line[start] == ' ' || line[start] == '\t' || line[start] == '\r')) {
            ++start;
        }
        std::size_t end = line.size();
        while (end > start && (line[end - 1] == ' ' || line[end - 1] == '\t' || line[end - 1] == '\r')) {
            --end;
        }
        std::string trimmed = line.substr(start, end - start);

        if (trimmed.size() == 1 && trimmed[0] >= '1' && trimmed[0] <= '4') {
            int choice = static_cast<int>(trimmed[0] - '0');
            if (choice == 4) {
                int exitRow = gCompactFallback ? (gPromptRow1Based + 2) : (gOffsetY + ((gLastTermRows < DESIGN_HEIGHT) ? 30 : DESIGN_HEIGHT));
                std::ostringstream exitPos;
                exitPos << "\033[" << exitRow << ";1H\033[0m\n";
                writeBuffered(exitPos.str());
            } else {
                std::cout << "\033[0m" << std::flush;
            }
            return choice;
        }

        // Invalid input: re-render prompt line cleanly with short red error and ask again
        int clearWidth = gCompactFallback ? ((gLastTermCols >= 40) ? gLastTermCols - 2 : 38) : 118;
        int promptStartCol = gCompactFallback ? 2 : (gOffsetX + 3);
        std::ostringstream out;
        out << "\033[" << gPromptRow1Based << ";1H"
            << "\033[48;2;5;3;10m" << std::string(static_cast<std::size_t>(clearWidth), ' ')
            << "\033[" << gPromptRow1Based << ";" << promptStartCol << "H"
            << "\033[1;38;2;138;43;226m❯\033[0m\033[48;2;5;3;10m "
            << "\033[38;2;243;236;255mSelect an option [1-4]: "
            << "\033[38;2;138;43;226m█"
            << "\033[38;2;255;85;85m  Invalid choice — enter 1-4."
            << "\033[" << gPromptRow1Based << ";" << gPromptCol1Based << "H"
            << "\033[38;2;243;236;255m\033[48;2;5;3;10m\033[?25h";
        writeBuffered(out.str());
    }
}

} // namespace ui
