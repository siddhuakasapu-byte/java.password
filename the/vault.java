package the;

import java.io.*;

import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

public class PasswordVaultApp {

    // ===== Domain & Config =====
    private static class PasswordEntry implements Serializable {
        String id;
        String username;
        String password;   // stored as entered (you can pre-encrypt if you like)
        Instant createdAt;

        PasswordEntry(String id, String username, String password) {
            this.id = id;
            this.username = username;
            this.password = password;
            this.createdAt = Instant.now();
        }
    }

    private static class AuthFailedException extends Exception {
        AuthFailedException(String msg) { super(msg); }
    }

    private static class WeakPasswordException extends Exception {
        WeakPasswordException(String msg) { super(msg); }
    }

    // strong password regex: at least 1 upper, 1 digit, 1 symbol, min 8 chars[web:39]
    private static final Pattern STRONG_PW = Pattern.compile(
            "^(?=.*[A-Z])(?=.*\\d)(?=.*[!@#$%^&*()_+=\\-{}\\[\\]:;\"'<>,.?/]).{8,}$"
    );

    private static final String VAULT_PATH = "vault.dat";
    private static final String AUDIT_LOG_PATH = "audit_log.txt";
    private static final byte[] SALT = "fixed-demo-salt".getBytes(); // acts as salt for key derivation

    // in-memory map
    private static Map<String, PasswordEntry> entries = new HashMap<>();

    // ===== XOR "Cipher" (Strategy logic in-place) =====
    private static byte[] xorWithKey(byte[] input, byte[] key) {
        byte[] out = new byte[input.length];
        for (int i = 0; i < input.length; i++) {
            int k = key[i % key.length] & 0xFF;      // modular arithmetic on index
            out[i] = (byte) (input[i] ^ k);          // XOR encryption/decryption
        }
        return out;
    }

    // toy key derivation using modular arithmetic on indices[web:24]
    private static byte[] deriveKey(String masterPassword) {
        byte[] mp = masterPassword.getBytes();
        byte[] key = new byte[Math.max(mp.length, SALT.length)];
        for (int i = 0; i < key.length; i++) {
            byte a = mp[i % mp.length];
            byte b = SALT[i % SALT.length];
            key[i] = (byte) (a ^ b);    // XOR with salt
        }
        return key;
    }

    // ===== Persistence: serialize Map<String, PasswordEntry> to vault.dat =====
    private static void loadVault(String masterPassword) throws Exception {
        Path vaultFile = Paths.get(VAULT_PATH);
        if (!Files.exists(vaultFile)) {
            entries = new HashMap<>();
            return;
        }
        byte[] encrypted = Files.readAllBytes(vaultFile);
        byte[] key = deriveKey(masterPassword);
        byte[] serialized = xorWithKey(encrypted, key);

        try (ObjectInputStream ois =
                     new ObjectInputStream(new ByteArrayInputStream(serialized))) {
            Object obj = ois.readObject();
            @SuppressWarnings("unchecked")
            Map<String, PasswordEntry> loaded = (Map<String, PasswordEntry>) obj;
            entries = loaded;
        }
    }

    private static void saveVault(String masterPassword) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream oos = new ObjectOutputStream(bos)) {
            oos.writeObject(entries);
        }
        byte[] serialized = bos.toByteArray();
        byte[] key = deriveKey(masterPassword);
        byte[] encrypted = xorWithKey(serialized, key);
        Files.write(Paths.get(VAULT_PATH), encrypted);
    }

    // ===== Operations: Add, Retrieve, Delete, Export =====
    private static void addEntry(String id, String username, String password)
            throws WeakPasswordException {
        if (!STRONG_PW.matcher(password).matches()) {
            throw new WeakPasswordException("Password must contain uppercase, digit, symbol and be 8+ chars.");
        }
        PasswordEntry entry = new PasswordEntry(id, username, password);
        entries.put(id, entry);
        logAudit("ADD", id);
    }

    private static PasswordEntry retrieveEntry(String id) {
        PasswordEntry e = entries.get(id);
        logAudit("RETRIEVE", id);
        return e;
    }

    private static void deleteEntry(String id) {
        entries.remove(id);
        logAudit("DELETE", id);
    }

    private static void exportPlaintext(String filePath, String masterPassword)
            throws AuthFailedException, IOException {
        // stub "auth" – just check provided
        if (masterPassword == null || masterPassword.isBlank()) {
            throw new AuthFailedException("Master password required for export.");
        }
        try (BufferedWriter bw = Files.newBufferedWriter(Paths.get(filePath))) {
            for (PasswordEntry e : entries.values()) {
                bw.write(e.id + "," + e.username + "," + e.password);
                bw.newLine();
            }
        }
        logAudit("EXPORT", filePath);
    }

    // ===== Audit logging =====
    private static void logAudit(String op, String target) {
        try {
            String line = Instant.now() + " " + op + " " + target + System.lineSeparator();
            Files.writeString(Paths.get(AUDIT_LOG_PATH), line,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException ignored) {}
    }

    // ===== Entropy helper (for math explanation, not used in logic) =====
    // H ≈ log2(|C|^n) = n * log2(|C|)
    private static double approximateEntropy(int charsetSize, int length) {
        return length * (Math.log(charsetSize) / Math.log(2.0));
    }

    // ===== CLI =====
    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);
        System.out.print("Master password: ");
        String masterPassword = sc.nextLine();

        try {
            loadVault(masterPassword);
        } catch (Exception e) {
            System.out.println("Could not load vault: " + e.getMessage());
        }

        boolean running = true;
        while (running) {
            System.out.println("\nOptions: [1] Add  [2] Retrieve  [3] Delete  [4] Export  [0] Exit");
            System.out.print("Choose: ");
            String choice = sc.nextLine();

            try {
                switch (choice) {
                    case "1":
                        System.out.print("Id (site/app): ");
                        String id = sc.nextLine();
                        System.out.print("Username: ");
                        String user = sc.nextLine();
                        System.out.print("Password: ");
                        String pw = sc.nextLine();
                        addEntry(id, user, pw);
                        System.out.println("Entry added.");

                        // example entropy display: assume charset ~ 70
                        double H = approximateEntropy(70, pw.length());
                        System.out.printf("Approx. entropy: %.2f bits%n", H);
                        break;

                    case "2":
                        System.out.print("Id to retrieve: ");
                        String rid = sc.nextLine();
                        PasswordEntry r = retrieveEntry(rid);
                        if (r == null) {
                            System.out.println("Not found.");
                        } else {
                            System.out.println("Username: " + r.username);
                            System.out.println("Password: " + r.password);
                        }
                        break;

                    case "3":
                        System.out.print("Id to delete: ");
                        String did = sc.nextLine();
                        deleteEntry(did);
                        System.out.println("Deleted if existed.");
                        break;

                    case "4":
                        System.out.print("Export path: ");
                        String path = sc.nextLine();
                        exportPlaintext(path, masterPassword);
                        System.out.println("Exported.");
                        break;

                    case "0":
                        running = false;
                        break;

                    default:
                        System.out.println("Unknown option.");
                }

                // persist after each command
                try {
                    saveVault(masterPassword);
                } catch (Exception e) {
                    System.out.println("Failed to save vault: " + e.getMessage());
                }

            } catch (WeakPasswordException wpe) {
                System.out.println("Weak password: " + wpe.getMessage());
            } catch (AuthFailedException afe) {
                System.out.println("Auth failed: " + afe.getMessage());
            } catch (Exception e) {
                System.out.println("Error: " + e.getMessage());
            }
        }

        sc.close();
    }
}


