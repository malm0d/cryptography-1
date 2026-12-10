from math import isqrt

# Rounding sqrt(N) up to closest int reveals A
# ceil(sqrt(N)) == isqrt(N - 1) + 1

def challenge1(N: int) -> int:
    A = isqrt(N - 1) + 1
    x = isqrt((A * A) - N)

    return A - x


# We showed: sqrt(N) <= A < sqrt(N) + 2^20
def challenge2(N: int) -> int:
    A = isqrt(N - 1) + 1

    # i = {A, A+1, ... A + 2^20}
    for i in range(A, A + 1 << 20):
        x = isqrt((i * i) - N)
        candidate_prime = i - x
        if N % candidate_prime == 0:
            return candidate_prime

    raise Exception("Not found")


# We saw, A = (3p + 2q) / 2 is not in integer, but a = 2A is an integer.
# We showed (A - sqrt(6N)) < 1, then (a - sqrt(24N)) < 1; so a = ceil(sqrt(24N)).
# Then x = sqrt(A^2 - 6N)  =>  2x = sqrt(a^2 - 24N) = | 3p - 2q |.
# Since we have that |3p - 2q| < N^(1/4), then we could have that either 3p < 2q, or 2q < 3p.
# Then the smaller or the two primes could be: (a - 2x) = 6p or 4q.
def challenge3(N: int) -> int:
    a = isqrt((24 * N) - 1) + 1
    two_x = isqrt((a * a) - (24 * N))

    # 2x = sqrt(a^2 - 24N) overflows - by floating point
    # => (2x)^2 = a^2 - 24N
    assert (two_x * two_x) == (a * a) - (24 * N)

    candidate = a - two_x

    if N % (candidate // 6) == 0:
        return (candidate // 6)

    if N % (candidate // 4) == 0:
        return (candidate // 4)

    raise Exception("Not found")


def challenge4(N: int, C: int) -> str:
    # Factor N into its primes: p, q.
    p = challenge1(N)
    q = N // p

    assert N == p * q

    phi_N = (p - 1) * (q - 1)
    e: int = 65537
    d = pow(e, -1, phi_N)

    # RSA: e * d = 1 mod phi(N)
    assert (e * d) % phi_N == 1

    m: bytes = pow(C, d, N).to_bytes(N.bit_length() // 8, "big")

    # PKCS1: most significant two byte should be 0x02
    assert m[:1] == b"\x02"

    # PKCS1 separator: "0x00"
    sep_idx: int = m.rindex(b"\x00")

    return m[sep_idx + 1 : ]


def main():
    N1: int = 179769313486231590772930519078902473361797697894230657273430081157732675805505620686985379449212982959585501387537164015710139858647833778606925583497541085196591615128057575940752635007475935288710823649949940771895617054361149474865046711015101563940680527540071584560878577663743040086340742855278549092581
    N2: int = 648455842808071669662824265346772278726343720706976263060439070378797308618081116462714015276061417569195587321840254520655424906719892428844841839353281972988531310511738648965962582821502504990264452100885281673303711142296421027840289307657458645233683357077834689715838646088239640236866252211790085787877
    N3: int = 720062263747350425279564435525583738338084451473999841826653057981916355690188337790423408664187663938485175264994017897083524079135686877441155132015188279331812309091996246361896836573643119174094961348524639707885238799396839230364676670221627018353299443241192173812729276147530748597302192751375739387929

    C: int = 22096451867410381776306561134883418017410069787892831071731839143676135600120538004282329650473509424343946219751512256465839967942889460764542040581564748988013734864120452325229320176487916666402997509188729971690526083222067771600019329260870009579993724077458967773697817571267229951148662959627934791540

    print(challenge1(N1))
    print()
    print(challenge2(N2))
    print()
    print(challenge3(N3))
    print()
    print(challenge4(N1, C))
    

if __name__ == "__main__":
    main()