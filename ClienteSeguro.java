import java.io.*;
import java.net.*;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import java.util.Scanner;

public class ClienteSeguro {
    private static final String SERVER_IP = "127.0.0.1";
    private static final int PORT = 8888;
    private static final String RSA_ALGORITHM = "RSA";
    private static final String AES_ALGORITHM = "AES";

    private SecretKey sharedAesKey;
    private PublicKey serverPublicKey;

    public static void main(String[] args) {
        new ClienteSeguro().startClient();
    }

    private void startClient() {
        try (Socket socket = new Socket(SERVER_IP, PORT)) {
            System.out.println("✅ Conectado al servidor: " + SERVER_IP + ":" + PORT);

            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());

            // 1. Recibir Clave Pública RSA del Servidor
            ObjectInputStream keyIn = new ObjectInputStream(in);
            serverPublicKey = (PublicKey) keyIn.readObject();
            System.out.println("🔑 Clave pública RSA del servidor recibida.");

            // 2. Generar Clave Simétrica AES
            KeyGenerator keyGen = KeyGenerator.getInstance(AES_ALGORITHM);
            keyGen.init(256); // AES-256
            sharedAesKey = keyGen.generateKey();
            System.out.println("🔐 Clave simétrica AES generada.");

            // 3. Cifrar la Clave AES con la Clave Pública RSA
            Cipher rsaCipher = Cipher.getInstance(RSA_ALGORITHM);
            rsaCipher.init(Cipher.ENCRYPT_MODE, serverPublicKey);
            byte[] encryptedAesKey = rsaCipher.doFinal(sharedAesKey.getEncoded());
            
            // 4. Enviar la Clave AES Cifrada al Servidor
            out.writeInt(encryptedAesKey.length);
            out.write(encryptedAesKey);
            out.flush();
            System.out.println("🔒 Clave AES cifrada enviada. ¡Canal seguro establecido!");

            // 5. Bucle del Juego Cifrado
            secureGameLoop(socket, in, out);

        } catch (Exception e) {
            System.err.println("Error en la conexión o comunicación: " + e.getMessage());
        }
    }

    // Función para generar un valor aleatorio (nonce)
    private String generateNonce() {
        return Long.toHexString(Double.doubleToLongBits(Math.random()));
    }
    
    // Función para generar el hash de compromiso (SHA-256)
    private byte[] hashSHA256(String input) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(input.getBytes());
    }

    private void secureGameLoop(Socket socket, DataInputStream in, DataOutputStream out) throws Exception {
        Cipher aesEncrypt = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aesEncrypt.init(Cipher.ENCRYPT_MODE, sharedAesKey);
        
        Cipher aesDecrypt = Cipher.getInstance("AES/ECB/PKCS5Padding");
        aesDecrypt.init(Cipher.DECRYPT_MODE, sharedAesKey);

        Scanner scanner = new Scanner(System.in);
        
        while (socket.isConnected()) {
            System.out.println("\n-------------------------------------------");
            System.out.println("👤 Turno del Cliente.");

            // --- 1. Cliente elige jugada y genera Nonce ---
            String clientMove = "";
            while(true) {
                System.out.print("Elige (piedra, papel, tijera) o 'salir': ");
                clientMove = scanner.nextLine().toLowerCase();
                if (clientMove.equals("salir")) {
                    sendEncryptedMessage(aesEncrypt, out, "salir");
                    return;
                }
                if (clientMove.matches("piedra|papel|tijera")) {
                    break;
                }
                System.out.println("Opción inválida. Intenta de nuevo.");
            }
            String nonce = generateNonce();
            String revelationString = clientMove + ":" + nonce;

            // --- 2. Cliente genera y envía el compromiso (Hash Cifrado) ---
            byte[] commitment = hashSHA256(revelationString);
            byte[] encryptedCommitment = aesEncrypt.doFinal(commitment);
            
            System.out.println("Enviando compromiso cifrado al Servidor...");
            out.writeInt(encryptedCommitment.length);
            out.write(encryptedCommitment);
            out.flush();
            System.out.println("✅ Compromiso enviado.");

            // --- 3. Cliente recibe la jugada del servidor (revelación) ---
            System.out.println("Esperando jugada cifrada del Servidor...");
            
            // Recibir [Longitud_Jugada] [Jugada Cifrada]
            int serverMoveLength = in.readInt();
            byte[] encryptedServerMove = new byte[serverMoveLength];
            in.readFully(encryptedServerMove);
            
            // Descifrar la jugada del servidor
            byte[] decryptedServerMove = aesDecrypt.doFinal(encryptedServerMove);
            String serverMove = new String(decryptedServerMove);
            
            if (serverMove.equalsIgnoreCase("salir")) {
                System.out.println("Servidor terminó la sesión.");
                break;
            }
            
            System.out.println("✅ Jugada del Servidor recibida y descifrada: " + serverMove);

            // --- 4. Cliente revela su jugada + Nonce ---
            System.out.println("Enviando revelación (Jugada + Nonce) al Servidor...");
            
            byte[] encryptedRevelation = aesEncrypt.doFinal(revelationString.getBytes());
            out.writeInt(encryptedRevelation.length);
            out.write(encryptedRevelation);
            out.flush();
            System.out.println("✅ Revelación enviada. Esperando resultado...");
            
            // El servidor procesará los datos y el ciclo se reiniciará para la siguiente ronda.
        }
    }
    
    // Función auxiliar para enviar mensajes cifrados
    private void sendEncryptedMessage(Cipher aesEncrypt, DataOutputStream out, String message) throws Exception {
        byte[] encryptedData = aesEncrypt.doFinal(message.getBytes());
        out.writeInt(encryptedData.length);
        out.write(encryptedData);
        out.flush();
    }
}