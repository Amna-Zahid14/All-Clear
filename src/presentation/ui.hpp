#ifndef ALLCLEAR_UI_HPP
#define ALLCLEAR_UI_HPP

#include <string>

namespace ui {

struct BannerInfo {
    int signatures = 1;
    bool vt_online = true;
    std::string vault_path = "D:\\Quarantine";
    std::string version = "v3.0.0";
};

void render_banner(const BannerInfo& info);
void render_main_menu();
int prompt_choice(); // returns 1-4

} // namespace ui

#endif // ALLCLEAR_UI_HPP
