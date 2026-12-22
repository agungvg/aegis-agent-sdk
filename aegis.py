def check(amount,recipient,policy):
 if amount>policy["max"]: return "DENY amount"
 if recipient not in policy["allow"]: return "DENY recipient"
 return "ALLOW"
if __name__=="__main__":
 p={"max":100,"allow":["alice"]}
 print(check(50,"alice",p),check(500,"alice",p),check(50,"bob",p))
