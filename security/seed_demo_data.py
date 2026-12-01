from security.models import create_user, verify_user, log_event

demo_users = [("manya", "SecurePass1!"), ("admin", "AdminPass2!"), ("guest", "GuestPass3!")]
for username, pw in demo_users:
    create_user(username, pw)

# a few realistic events: successes, failures, and a lockout
verify_user("manya", "SecurePass1!"); log_event("LOGIN_SUCCESS", "manya")
verify_user("admin", "wrongpass");   log_event("LOGIN_FAILED", "admin")
for _ in range(5):
    log_event("LOGIN_FAILED", "guest")   # triggers your brute-force threshold (5)
log_event("ACCOUNT_LOCKED", "guest")