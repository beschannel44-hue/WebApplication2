using System.Security.Cryptography;
using System.Text;

namespace WebApplication2.Services;

public class EncryptionService
{
    private readonly byte[] _key;

    public EncryptionService(IConfiguration config)
    {
        var base64Key = config["Encryption:MasterKey"]
            ?? throw new InvalidOperationException("Мастер-ключ не задан!");

        _key = Convert.FromBase64String(base64Key);
        if (_key.Length != 32)
            throw new ArgumentException("Ключ должен быть 32 байта.");
    }

    public (byte[] Ciphertext, byte[] Nonce, byte[] Tag) Encrypt(string plainText)
    {
        byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
        byte[] ciphertext = new byte[plainBytes.Length];
        byte[] nonce = new byte[AesGcm.NonceByteSizes.MaxSize];
        byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

        RandomNumberGenerator.Fill(nonce);

        using var aes = new AesGcm(_key, AesGcm.TagByteSizes.MaxSize);
        aes.Encrypt(nonce, plainBytes, ciphertext, tag);

        return (ciphertext, nonce, tag);
    }

    public string Decrypt(byte[] ciphertext, byte[] nonce, byte[] tag)
    {
        byte[] plainBytes = new byte[ciphertext.Length];

        using var aes = new AesGcm(_key, AesGcm.TagByteSizes.MaxSize);
        aes.Decrypt(nonce, ciphertext, tag, plainBytes);

        return Encoding.UTF8.GetString(plainBytes);
    }
}

