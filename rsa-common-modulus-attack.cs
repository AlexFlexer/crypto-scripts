#:package BouncyCastle.Cryptography@2.8.0-beta.349

using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

var keys = GenerateCommonModulusKeys(
    2048,
    65_537.SysIToBcBI(),
    Org.BouncyCastle.Math.BigInteger.ProbablePrime(256, new SecureRandom())
);
var pubKey1 = keys[0].Public as RsaKeyParameters;
var pubKey2 = keys[1].Public as RsaKeyParameters;

var bytes = Encoding.UTF8.GetBytes("Hello world");
var message = new System.Numerics.BigInteger(bytes, isUnsigned: true, isBigEndian: true);

var ct1 = System.Numerics.BigInteger
    .ModPow(message, pubKey1!.Exponent.BcBIToSysBI(), pubKey1.Modulus.BcBIToSysBI())
    .SysBIToBcBI()
    .ToByteArrayUnsigned();

var ct2 = System.Numerics.BigInteger
    .ModPow(message, pubKey2!.Exponent.BcBIToSysBI(), pubKey2.Modulus.BcBIToSysBI())
    .SysBIToBcBI()
    .ToByteArrayUnsigned();

byte[] recoveredBytes = RunEgcdAttack(pubKey1, pubKey2, ct1, ct2);
Console.WriteLine($"Decrypted: {Encoding.UTF8.GetString(recoveredBytes)}");

static byte[] RunEgcdAttack(RsaKeyParameters key1, RsaKeyParameters key2, byte[] ciphertext1, byte[] ciphertext2)
{
    var e1 = key1.Exponent.BcBIToSysBI();
    var e2 = key2.Exponent.BcBIToSysBI();

    if (System.Numerics.BigInteger.GreatestCommonDivisor(e1, e2) != 1)
        throw new NotSupportedException("only {gcd(e1, e2) == 1} cases are supported for now");

    if (key1.Modulus.BcBIToSysBI() != key2.Modulus.BcBIToSysBI())
        throw new InvalidOperationException("keys must have same modulus");

    var biggest = System.Numerics.BigInteger.Max(e1, e2);
    var smallest = System.Numerics.BigInteger.Min(e1, e2);
    var ctBiggest = new System.Numerics.BigInteger(biggest == e1 ? ciphertext1 : ciphertext2, isUnsigned: true, isBigEndian: true);
    var ctSmallest = new System.Numerics.BigInteger(biggest == e1 ? ciphertext2 : ciphertext1, isUnsigned: true, isBigEndian: true);

    while (smallest != 1)
    {
        var q = biggest / smallest;

        var tmp = biggest;
        biggest = smallest;
        smallest = tmp % smallest;

        var tmp2 = ctBiggest;
        ctBiggest = ctSmallest;
        ctSmallest = ModDiv(tmp2, System.Numerics.BigInteger.ModPow(ctSmallest, q, key1.Modulus.BcBIToSysBI()), key1.Modulus.BcBIToSysBI());
    }

    return ctSmallest.SysBIToBcBI().ToByteArray();
}

static System.Numerics.BigInteger ModDiv(System.Numerics.BigInteger a, System.Numerics.BigInteger b, System.Numerics.BigInteger m)
{
    if (m <= 0)
        throw new ArgumentOutOfRangeException(nameof(m), "Modulus must be positive.");

    // Normalize inputs into [0, m - 1]
    a = ((a % m) + m) % m;
    b = ((b % m) + m) % m;

    var bInverse = b.SysBIToBcBI().ModInverse(m.SysBIToBcBI()).BcBIToSysBI();
    return (a * bInverse) % m;
}

static AsymmetricCipherKeyPair[] GenerateCommonModulusKeys(
    int keySizeBits,
    params Org.BouncyCastle.Math.BigInteger[] publicExponents)
{
    if (publicExponents == null || publicExponents.Length == 0)
        throw new ArgumentException("Provide at least one public exponent.");
    
    var random = new SecureRandom();
    var genParams = new RsaKeyGenerationParameters(
        publicExponents[0], random, keySizeBits, certainty: 112);

    var generator = new RsaKeyPairGenerator();
    generator.Init(genParams);
    AsymmetricCipherKeyPair basePair = generator.GenerateKeyPair();

    var basePriv = (RsaPrivateCrtKeyParameters)basePair.Private;
    var n = basePriv.Modulus;
    var p = basePriv.P;
    var q = basePriv.Q;

    // Compute Carmichael's totient: lambda(n) = lcm(p - 1, q - 1)
    // (Bouncy Castle uses lambda(n) internally rather than phi(n) = (p-1)*(q-1))
    var pMinus1 = p.Subtract(Org.BouncyCastle.Math.BigInteger.One);
    var qMinus1 = q.Subtract(Org.BouncyCastle.Math.BigInteger.One);
    var gcd = pMinus1.Gcd(qMinus1);
    var lambda = pMinus1.Divide(gcd).Multiply(qMinus1);

    var results = new AsymmetricCipherKeyPair[publicExponents.Length];
    results[0] = basePair;
    
    for (int i = 1; i < publicExponents.Length; i++)
    {
        var e = publicExponents[i];

        if (!e.Gcd(lambda).Equals(Org.BouncyCastle.Math.BigInteger.One))
            throw new ArgumentException($"Exponent at index {i} ({e}) is not coprime to lambda(N).");

        // Compute private exponent d = e^(-1) mod lambda(N)
        var d = e.ModInverse(lambda);

        // Compute Chinese Remainder Theorem (CRT) parameters required by Bouncy Castle
        var dP = d.Remainder(pMinus1);
        var dQ = d.Remainder(qMinus1);
        var qInv = q.ModInverse(p);

        var pubKey = new RsaKeyParameters(isPrivate: false, n, e);
        var privKey = new RsaPrivateCrtKeyParameters(n, e, d, p, q, dP, dQ, qInv);

        results[i] = new AsymmetricCipherKeyPair(pubKey, privKey);
    }

    return results;
}

internal static class Utils
{
    public static Org.BouncyCastle.Math.BigInteger SysIToBcBI(this int num)
    {
        return SysBIToBcBI(num);
    }
    
    public static System.Numerics.BigInteger BcBIToSysBI(this Org.BouncyCastle.Math.BigInteger num)
    {
        return System.Numerics.BigInteger.Parse(num.ToString());
    }

    public static Org.BouncyCastle.Math.BigInteger SysBIToBcBI(this System.Numerics.BigInteger num)
    {
        return new Org.BouncyCastle.Math.BigInteger(num.ToString());
    }
}