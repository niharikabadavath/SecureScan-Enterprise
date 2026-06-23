PYTHON_RULES = {
    "os.system(": (
        "HIGH",
        "Command Injection Risk"
    ),

    "password =": (
        "HIGH",
        "Hardcoded Password"
    ),

    "eval(": (
        "HIGH",
        "Unsafe Code Execution"
    )
}


JAVA_RULES = {
    "createStatement(": (
        "HIGH",
        "Possible SQL Injection"
    ),

    "Runtime.getRuntime().exec": (
        "HIGH",
        "Command Execution Risk"
    )
}


HTML_RULES = {
    "<input": (
        "LOW",
        "Input Validation Required"
    ),

    "password": (
        "MEDIUM",
        "Password Field Found"
    )
}