import getpass
import string


def evaluate_password(password):

    if not password:
        return {
            "success": False,
            "error": "Please enter a password."
        }

    criteria = {
        "12 or more characters": len(password) >= 12,
        "Lowercase letters": any(c.islower() for c in password),
        "Uppercase letters": any(c.isupper() for c in password),
        "Numbers": any(c.isdigit() for c in password),
        "Special characters": any(c in string.punctuation for c in password)
    }

    score = sum(criteria.values())

    if score <= 2:
        strength = "WEAK"
    elif score <= 4:
        strength = "MODERATE"
    else:
        strength = "STRONG"

    suggestions = [
        name for name, passed in criteria.items()
        if not passed
    ]

    return {
        "success": True,
        "score": score,
        "maximum": 5,
        "strength": strength,
        "criteria": criteria,
        "suggestions": suggestions,
        "message": "Password was not saved."
    }


def check_password():

    print("\n--- THUGSEC PASSWORD CHECKER ---")

    password = getpass.getpass("Enter test password (hidden): ")

    result = evaluate_password(password)

    if not result["success"]:
        print(result["error"])
        return

    print("\nRESULT")
    print("Criteria met:", result["score"], "/", result["maximum"])
    print("Strength:", result["strength"])

    for name, passed in result["criteria"].items():
        print(("PASS: " if passed else "FAIL: ") + name)

    if result["suggestions"]:
        print("\nSuggestions:")
        for suggestion in result["suggestions"]:
            print("- Improve: " + suggestion)

    print("\nPassword was not saved.")


if __name__ == "__main__":
    check_password()
