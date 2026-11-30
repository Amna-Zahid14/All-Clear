// main.cpp — program entry point (§5.17)
// §9 Topic Traceability: argv parsing; calls ConsoleView menu loop or
//   single-shot scan; invokes ContextMenuInstaller for install/uninstall;
//   catches AppException at the top and prints plain-language errors (§7.3).

#include <iostream>
#include <string>
#include "core/FileController.h"
#include "presentation/ConsoleView.h"
#include "platform/ContextMenuInstaller.h"
#include "core/AppException.h"

// Parses argv:
//   bare file path          → one-shot scan then exit
//   --paused                → used by right-click launch; waits for keypress after verdict
//   --install-context-menu  → calls ContextMenuInstaller::install()
//   --uninstall-context-menu→ calls ContextMenuInstaller::uninstall()
//   no arguments            → interactive menu loop (§7.2)
int main(int argc, char* argv[]) {
    ConsoleView::enableAnsiColors();
    ConsoleView view;

    try {
        if (argc > 1) {
            std::string arg1 = argv[1];

            if (arg1 == "--install-context-menu") {
                ContextMenuInstaller::install(argv[0]);
                return 0;
            }

            if (arg1 == "--uninstall-context-menu") {
                ContextMenuInstaller::uninstall();
                return 0;
            }

            // Single-shot scan: argv[1] is the target file path
            bool pauseAfterScan = false;
            if (argc > 2 && std::string(argv[2]) == "--paused") {
                pauseAfterScan = true;
            }

            std::cout << "\n[AllClear] Initiating inspection for: " << arg1 << " ...\n";
            FileController controller("signatures.csv", "history.dat", "quarantine", "rules.txt");
            controller.processFile(arg1);

            if (pauseAfterScan) {
                std::cout << "Press Enter to close window...";
                std::cin.get();
            }
            return 0;
        }

        // Interactive menu loop when no arguments are passed (§7.2)
        int choice = 0;
        while (choice != 4) {
            view.printMenu();
            if (!(std::cin >> choice)) {
                std::cin.clear();
                std::string discard;
                std::getline(std::cin, discard);
                continue;
            }

            if (choice == 1) {
                std::cout << "Enter target file path to inspect: ";
                std::string filePath;
                std::cin >> filePath;
                FileController controller("signatures.csv", "history.dat", "quarantine", "rules.txt");
                controller.processFile(filePath);
            } else if (choice == 2) {
                std::cout << "\n[*] Scan History Feature:\n";
                std::cout << "    Binary history database (history.dat) managed via ScanHistory.\n";
            } else if (choice == 3) {
                std::cout << "\n[*] Signatures & Policy Rules:\n";
                std::cout << "    CSV Database: signatures.csv\n";
                std::cout << "    Policy Rules: rules.txt\n";
            } else if (choice == 4) {
                std::cout << "\nExiting AllClear. Stay safe!\n";
            } else {
                std::cout << "Invalid selection. Please choose an option from 1 to 4.\n";
            }
        }
    } catch (const AppException& ex) {
        view.printError(ex);
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "\n[!] Standard System Error: " << ex.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "\n[!] An unhandled internal exception occurred.\n";
        return 1;
    }

    return 0;
}
