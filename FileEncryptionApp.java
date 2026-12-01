package encryption;

import java.io.Console;
import java.io.IOException;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Scanner;
import javax.crypto.AEADBadTagException;

// Parses the command-line action, reads a hidden passphrase when possible, and reports errors.
public final class FileEncryptionApp {
    private FileEncryptionApp() {
    }

    public static void main(String[] args) {
        if (args.length != 3 || (!"encrypt".equalsIgnoreCase(args[0])
                && !"decrypt".equalsIgnoreCase(args[0]))) {
            System.err.println("Usage: java encryption.FileEncryptionApp <encrypt|decrypt> <input> <output>");
            return;
        }

        Console console = System.console();
        Scanner scanner = console == null ? new Scanner(System.in) : null;
        char[] passphrase = readPassphrase(console, scanner);
        boolean failed = false;
        try {
            FileCrypto fileCrypto = new FileCrypto();
            if ("encrypt".equalsIgnoreCase(args[0])) {
                fileCrypto.encrypt(Paths.get(args[1]), Paths.get(args[2]), passphrase);
            } else {
                fileCrypto.decrypt(Paths.get(args[1]), Paths.get(args[2]), passphrase);
            }
            System.out.println("Operation completed successfully.");
        } catch (AEADBadTagException ex) {
            failed = true;
            System.err.println("Decryption failed: the passphrase is incorrect or the file was modified.");
        } catch (IllegalArgumentException | IOException | GeneralSecurityException ex) {
            failed = true;
            System.err.println("Operation failed: " + ex.getMessage());
        } finally {
            Arrays.fill(passphrase, '\0');
        }
        if (failed) {
            System.exit(1);
        }
    }

    private static char[] readPassphrase(Console console, Scanner scanner) {
        if (console != null) {
            char[] passphrase = console.readPassword("Passphrase (12+ characters): ");
            return passphrase == null ? new char[0] : passphrase;
        }
        System.out.print("Passphrase (12+ characters): ");
        return scanner.hasNextLine() ? scanner.nextLine().toCharArray() : new char[0];
    }
}
