
import getpass
import string


def check_password():
    print("\n--- PASSWORD STRENGTH CHECKER ---")

    password = getpass.getpass("Enter test password (hidden): ")

    if not password:
        print("No password entered.")
        return

    score = 0

    if len(password) >= 12:
        score += 1

    if any(c.islower() for c in password):
        score += 1

    if any(c.isupper() for c in password):
        score += 1

    if any(c.isdigit() for c in password):
        score += 1

    if any(c in string.punctuation for c in password):
        score += 1

    print("\nRESULT")
    print("Criteria met:", score, "/ 5")

    if score <= 2:
        print("Strength: WEAK")
    elif score <= 4:
        print("Strength: MODERATE")
    else:
        print("Strength: STRONG")

    print("Password was not saved.")


if __name__ == "__main__":
    check_password()

