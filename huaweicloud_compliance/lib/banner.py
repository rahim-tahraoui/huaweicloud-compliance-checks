from colorama import Fore, Style

from huaweicloud_compliance.config.config import banner_color, orange_color, hwcc_version, timestamp


def print_banner(legend: bool = False, provider: str = None):
    """
    Prints the banner with optional legend for color codes.

    Parameters:
    - legend (bool): Flag to indicate whether to print the color legend or not.
    - provider (str): The provider being scanned (unused, kept for compatibility).
    """
    banner = rf"""{banner_color}
 _   _                             _    ____ _                 _
| | | |_   _  __ ___      _____  (_)  / ___| | ___  _   _  __| |
| |_| | | | |/ _` \ \ /\ / / _ \ | | | |   | |/ _ \| | | |/ _` |
|  _  | |_| | (_| |\ V  V /  __/ | | | |___| | (_) | |_| | (_| |
|_| |_|\__,_|\__,_| \_/\_/ \___| |_|  \____|_|\___/ \__,_|\__,_|
        Compliance Checks - v{hwcc_version}

{Fore.YELLOW}Date: {timestamp.strftime("%Y-%m-%d %H:%M:%S")}{Style.RESET_ALL}
"""
    print(banner)

    if legend:
        print(f"""
{Style.BRIGHT}Color code for results:{Style.RESET_ALL}
- {Fore.YELLOW}MANUAL (Manual check){Style.RESET_ALL}
- {Fore.GREEN}PASS (Recommended value){Style.RESET_ALL}
- {orange_color}MUTED (Muted by muted list){Style.RESET_ALL}
- {Fore.RED}FAIL (Fix required){Style.RESET_ALL}
            """)
