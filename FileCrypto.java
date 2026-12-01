package encryption;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

// Encrypts files with authenticated AES-GCM and derives keys from a passphrase.
public final class FileCrypto {
    private static final byte[] MAGIC = new byte[] {'S', 'F', 'E', 'N', 'C', 1};
    private static final int SALT_LENGTH_BYTES = 16;
    private static final int NONCE_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;
    private static final int ITERATIONS = 310000;
    private static final int KEY_LENGTH_BITS = 256;
    private final SecureRandom secureRandom = new SecureRandom();

    public void encrypt(Path input, Path output, char[] passphrase)
            throws IOException, GeneralSecurityException {
        validatePassphrase(passphrase);
        byte[] plaintext = Files.readAllBytes(input);
        byte[] salt = new byte[SALT_LENGTH_BYTES];
        byte[] nonce = new byte[NONCE_LENGTH_BYTES];
        secureRandom.nextBytes(salt);
        secureRandom.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, deriveKey(passphrase, salt),
                new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
        byte[] ciphertext = cipher.doFinal(plaintext);

        ByteArrayOutputStream encryptedFile = new ByteArrayOutputStream();
        encryptedFile.write(MAGIC);
        encryptedFile.write(salt);
        encryptedFile.write(nonce);
        encryptedFile.write(ciphertext);
        Files.write(output, encryptedFile.toByteArray());
    }

    public void decrypt(Path input, Path output, char[] passphrase)
            throws IOException, GeneralSecurityException {
        validatePassphrase(passphrase);
        byte[] encryptedFile = Files.readAllBytes(input);
        int headerLength = MAGIC.length + SALT_LENGTH_BYTES + NONCE_LENGTH_BYTES;
        if (encryptedFile.length < headerLength + TAG_LENGTH_BITS / 8
                || !hasValidHeader(encryptedFile)) {
            throw new IOException("The input is not a valid encrypted file.");
        }

        int saltStart = MAGIC.length;
        int nonceStart = saltStart + SALT_LENGTH_BYTES;
        int ciphertextStart = nonceStart + NONCE_LENGTH_BYTES;
        byte[] salt = Arrays.copyOfRange(encryptedFile, saltStart, nonceStart);
        byte[] nonce = Arrays.copyOfRange(encryptedFile, nonceStart, ciphertextStart);
        byte[] ciphertext = Arrays.copyOfRange(encryptedFile, ciphertextStart, encryptedFile.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, deriveKey(passphrase, salt),
                new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
        byte[] plaintext = cipher.doFinal(ciphertext);
        Files.write(output, plaintext);
    }

    private static SecretKey deriveKey(char[] passphrase, byte[] salt)
            throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(passphrase, salt, ITERATIONS, KEY_LENGTH_BITS);
        try {
            byte[] keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(keySpec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } finally {
            keySpec.clearPassword();
        }
    }

    private static boolean hasValidHeader(byte[] encryptedFile) {
        for (int i = 0; i < MAGIC.length; i++) {
            if (encryptedFile[i] != MAGIC[i]) {
                return false;
            }
        }
        return true;
    }

    private static void validatePassphrase(char[] passphrase) {
        if (passphrase == null || passphrase.length < 12) {
            throw new IllegalArgumentException("Passphrase must contain at least 12 characters.");
        }
    }
}
