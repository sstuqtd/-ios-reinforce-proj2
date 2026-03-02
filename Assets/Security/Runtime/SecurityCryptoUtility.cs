using System;
using System.Security.Cryptography;
using System.Text;

namespace IosReinforce.Security
{
    public static class SecurityCryptoUtility
    {
        public static byte[] EncryptBytes(byte[] plainBytes, byte[] key, byte[] iv)
        {
            if (plainBytes == null)
            {
                throw new ArgumentNullException(nameof(plainBytes));
            }

            using (Aes aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key;
                aes.IV = iv;

                using (ICryptoTransform encryptor = aes.CreateEncryptor())
                {
                    return encryptor.TransformFinalBlock(plainBytes, 0, plainBytes.Length);
                }
            }
        }

        public static byte[] DecryptBytes(byte[] cipherBytes, byte[] key, byte[] iv)
        {
            if (cipherBytes == null)
            {
                throw new ArgumentNullException(nameof(cipherBytes));
            }

            using (Aes aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = key;
                aes.IV = iv;

                using (ICryptoTransform decryptor = aes.CreateDecryptor())
                {
                    return decryptor.TransformFinalBlock(cipherBytes, 0, cipherBytes.Length);
                }
            }
        }

        public static string EncryptStringToBase64(string plainText, byte[] key, byte[] iv)
        {
            byte[] plainBytes = Encoding.UTF8.GetBytes(plainText);
            byte[] cipherBytes = EncryptBytes(plainBytes, key, iv);
            return Convert.ToBase64String(cipherBytes);
        }

        public static string DecryptStringFromBase64(string cipherTextBase64, byte[] key, byte[] iv)
        {
            byte[] cipherBytes = Convert.FromBase64String(cipherTextBase64);
            byte[] plainBytes = DecryptBytes(cipherBytes, key, iv);
            return Encoding.UTF8.GetString(plainBytes);
        }

        public static string ComputeSha256Hex(byte[] content)
        {
            using (SHA256 sha256 = SHA256.Create())
            {
                byte[] hash = sha256.ComputeHash(content);
                StringBuilder builder = new StringBuilder(hash.Length * 2);
                for (int i = 0; i < hash.Length; i++)
                {
                    builder.Append(hash[i].ToString("X2"));
                }

                return builder.ToString();
            }
        }

        public static bool TryDecodeBase64(string base64, out byte[] bytes)
        {
            try
            {
                bytes = Convert.FromBase64String(base64);
                return true;
            }
            catch
            {
                bytes = null;
                return false;
            }
        }
    }
}
