"""Week-1 Mini Security Toolkit Menu.

Three offline week-1 tools behind one menu (needs the whole repository).

Usage:
    python solution.py              # interactive menu
    python solution.py --tool url "https://example.com/?token=abc"
"""

import argparse
import getpass
import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def load_tool(folder):
    """Load another exercise by path (they are all named solution.py)."""
    path = REPO_ROOT / folder / "solution.py"
    name = "toolkit_" + folder.replace("/", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


password_tool = load_tool("day01/noon_password_entropy")
url_tool = load_tool("day03/noon_url_parser")
pattern_tool = load_tool("day07/noon_sqli_xss_detector")


def check_password(password):
    """Report entropy and weak patterns. The password itself is never shown."""
    bits = password_tool.entropy_bits(password)
    lines = [f"Entropy: {bits:.1f} bits ({password_tool.rate(bits)})"]
    lines += [f"Warning: password {p}" for p in password_tool.find_weaknesses(password)]
    return "\n".join(lines)


def check_url(url):
    """Split a URL into parts and show security hints."""
    try:
        return url_tool.format_report(url)
    except ValueError as err:  # for example an unclosed "[" in the host
        return f"Invalid URL: {err}"


def check_patterns(text):
    """Report which simple SQLi/XSS patterns match the text."""
    matches = pattern_tool.scan(text)
    if not matches:
        return "No pattern matched (this does not prove the text is safe)."
    return "\n".join(f"Flagged {category}: {rule}" for category, rule in matches)


# short name -> (menu title, input prompt, function to run)
TOOLS = {
    "password": ("Password strength checker", "Password (hidden): ", check_password),
    "url": ("URL inspector", "URL: ", check_url),
    "patterns": ("SQLi/XSS pattern detector", "Text: ", check_patterns),
}


def make_safe(report):
    """Escape control characters so untrusted input cannot control the terminal."""
    return "".join(c if c == "\n" or c.isprintable() else ascii(c)[1:-1] for c in report)


def run_tool(key, value=None, ask=input, ask_secret=getpass.getpass):
    """Run one tool and print its report. Prompt if no value was given."""
    _, prompt, function = TOOLS[key]
    if value is None:
        value = ask_secret(prompt) if key == "password" else ask(prompt)  # hide passwords
    if not value:
        print("Nothing entered.")
        return
    print(make_safe(function(value)))


def menu(ask=input, ask_secret=getpass.getpass):
    """Show the menu until the user quits."""
    choices = {str(number): key for number, key in enumerate(TOOLS, start=1)}
    while True:
        print("\n=== Week-1 Mini Security Toolkit ===")
        for number, key in choices.items():
            print(f"  {number}. {TOOLS[key][0]}")
        print("  q. Quit")
        try:
            choice = ask("Choose: ").strip().lower()
            if choice == "q":
                break
            if choice in choices:
                run_tool(choices[choice], ask=ask, ask_secret=ask_secret)
            else:
                print("Unknown choice, try again.")
        except (EOFError, KeyboardInterrupt):  # Ctrl+D / Ctrl+C
            print()
            break
    print("Goodbye.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Week-1 mini security toolkit.")
    parser.add_argument("--tool", choices=TOOLS, help="run one tool and exit")
    parser.add_argument("value", nargs="?",
                        help="input for --tool (omit passwords: shell history)")
    args = parser.parse_args(argv)
    if args.value is not None and not args.tool:
        parser.error("a value can only be used together with --tool")
    if args.tool:
        run_tool(args.tool, args.value)
    else:
        menu()
    return 0


if __name__ == "__main__":
    sys.exit(main())
