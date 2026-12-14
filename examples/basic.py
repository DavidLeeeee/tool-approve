"""Approve in code (a stand-in for a Slack bot or an approval page), then check the token."""

from tool_approve import Answer, ApprovalDenied, ApprovalGate, FunctionChannel, verify_token

KEY = "example-key-use-a-real-secret"


def manager_says_yes(request):  # your channel decides who answers
    print(f"request: {request.principal_id} wants {request.tool} {dict(request.args)}")
    return Answer(True, "kim", ("manager",))


approvals = ApprovalGate(FunctionChannel(manager_says_yes), approver_roles=["manager"], token_key=KEY)

approval = approvals.request("delete_user", {"user_id": "7", "password": "hunter2"}, principal_id="alice")
claims = verify_token(approval.token, KEY, tool="delete_user", args={"user_id": "7", "password": "hunter2"})
print("approved by", claims["approver"], "for", claims["sub"])

try:
    approvals.request("delete_user", {"user_id": "8"}, principal_id="kim")  # kim approving herself
except ApprovalDenied as exc:
    print("refused:", exc.reason)
