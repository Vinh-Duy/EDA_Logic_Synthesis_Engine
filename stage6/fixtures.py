"""Hand-constructed development cases. No evaluation corpus."""
from equivalence.qualification.fixtures import aag
from stage5.qualify import cases


def small():
    old = cases()
    gates, outputs = [], []
    for i in range(4):
        a,b,c = 6*i+2,6*i+4,6*i+6
        x = 2*(13+len(gates))
        gates.extend([(a,b),(a,c),(x+1,x+3)])
        outputs.append(x+5)
    return {'four-factors': aag(12,gates,outputs), **{name: old[name] for name in ('chain4','balanced','factor','shared-products','reuse','complement','dead')},
            # OR of two products. Balancing the left chain makes (a*b) a shared divisor.
            'balance-exposes-rewrite': aag(6, [(2,6),(14,10),(16,4),(2,4),(8,12),(20,22),(19,25)], [27]),
            # t=(a*b)*c has two consumers. Rewriting (t*!a) to zero frees t for balancing.
            'rewrite-exposes-balance': aag(4, [(2,4),(10,6),(12,8),(12,3)], [14,16]),
            'constants': aag(0, [], [0,1,0]),
            'mixed-depth': aag(4, [(2,4),(6,8),(10,12),(10,6),(16,8)], [14,18,18])}


def sizes():
    # Only the declared interface changes across the three factoring cases.
    def padded(n):
        return aag(n, [(2,4),(2,6),(2*n+3,2*n+5)], [2*n+7])
    chain = [(2,4)] + [(2*(2+k)+1, 2) for k in range(1, 509)]
    return {'interface-511': padded(507), 'interface-512': padded(508), 'interface-513': padded(509),
            'deep-512': aag(2, chain, [1022]),
            'wide-512': aag(256, [(4*k+2,4*k+4) for k in range(128)], [2*(257+k) for k in range(128)]),
            'shared-513': aag(3, [(2,4),(2,6),(9,11)], [13,8,10]*169)}
