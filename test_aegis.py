from aegis import check
p={'max':100,'allow':['alice']}
def test_policy():
 assert check(50,'alice',p)=='ALLOW'
 assert check(500,'alice',p).startswith('DENY')
 assert check(50,'bob',p).startswith('DENY')
