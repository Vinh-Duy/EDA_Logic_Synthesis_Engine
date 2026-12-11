"""Dense positional AAG workloads. Width has the family-specific meaning in the protocol."""
import random

VERSION = 'local-combinational-v1'
# Each deterministic parameter denotes one unit, never a population of seeds.
PILOT = [('skew',9),('tree',8),('adder',3),('redundant',6),('parity',7),('bank',518),('dag',23)]
DEV = [('adder',2),('parity',4),('tree',5),('skew',6),('redundant',3),('bank',16),('dag',13)]
EVALUATION = {
    'adder':[4,6,10,16,24], 'parity':[8,16,32,64,100],
    'skew':[12,25,48,96,155], 'tree':[13,27,51,97,157],
    'redundant':[5,8,12,18,33], 'bank':[64,193,451,511,512,513,601],
    'dag':[21,40,72,120,200,320],
}

def parameters(split):
    choices = {'development':DEV,'pilot':PILOT}
    rows = choices[split] if split in choices else [(f,w) for f,widths in EVALUATION.items() for w in widths]
    base = {'development':170000,'pilot':270000,'evaluation':370000}[split]
    return [dict(family=f,width=w,seed=base+i if f=='dag' else None) for i,(f,w) in enumerate(rows)]

def aag(n, outputs, gates=()):
    return ('\n'.join([f'aag {n + len(gates)} {n} 0 {len(outputs)} {len(gates)}',
                       *(str(2*k) for k in range(1, n+1)), *map(str, outputs),
                       *(f'{2*(n+k)} {a} {b}' for k, (a, b) in enumerate(gates, 1))]) + '\n').encode()



def generate(family,width,seed):
    n = {'adder':2*width,'redundant':3*width,'bank':(width-1)//3+1,'dag':7+(width//30)}.get(family,width)
    pins = list(range(2,2*n+1,2))
    gates = []
    def both(x,y):
        gates.append((x,y))
        return 2*(n+len(gates))
    def xor(x,y):
        return both(both(x,y^1)^1,both(x^1,y)^1)^1
    if family=='adder':
        carry=0
        outs=[]
        for x,y in zip(pins[:width],pins[width:]):
            t=xor(x,y)
            outs.append(xor(t,carry))
            carry=both(both(x,y)^1,both(t,carry)^1)^1
        outs.append(carry)
    elif family=='bank':
        k=n-1
        outs=[both(pins[0],p^(i%2)) for i,p in enumerate(pins[1:])]
        outs.extend(p^1 for p in outs[:width-(3*k+1)])
    elif family=='redundant':
        outs=[]
        for i in range(width):
            x,y,z=pins[3*i:3*i+3]
            left,right=both(x,y),both(x,z)
            repeated=both(y,x)
            outs.append(both(both(left^1,right^1)^1,both(repeated^1,z^1)^1))
    elif family=='tree':
        outs=pins
        while len(outs)>1:
            outs=[both(x,y) for x,y in zip(outs[::2],outs[1::2])]+(outs[-1:] if len(outs)%2 else [])
    elif family in ('skew','parity'):
        value=pins[0]
        for pin in pins[1:]:
            value=(both if family=='skew' else xor)(value,pin)
        outs=[value]
    elif family=='dag':
        rand=random.Random(seed)
        pool=pins.copy()
        for i in range(width):
            pool.append(both(pool[-1]^rand.randrange(2),rand.choice(pool[:-1])^rand.randrange(2)))
        outs=[pool[-1],pool[n+width//3],pool[n+2*width//3]^1]
    else:
        raise ValueError('unknown family')
    return aag(n,outs,gates)
