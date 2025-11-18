import java.io.*;
import java.net.*;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
import java.util.Scanner;

public class ServidorSeguro {
    private static final int PORT = 8888;
    private static final String RSA_ALGORITHM = "RSA";
    private static final String AES_ALGORITHM = "AES";

    private KeyPair keyPair;

    public static void main(String[] args) {
        new ServidorSeguro().startServer();
    }

    private void startServer() {
        try {
            // 1. Generar Par de Claves RSA
            System.out.println("🤖 Generando par de claves RSA (2048 bits)...");
            KeyPairGenerator keyGen = KeyPairGenerator.getInstance(RSA_ALGORITHM);
            keyGen.initialize(2048);
            keyPair = keyGen.generateKeyPair();
            System.out.println("✅ Claves RSA generadas.");

            ServerSocket serverSocket = new ServerSocket(PORT);
            System.out.println("✅ Servidor escuchando en el puerto " + PORT + "...");

            while (true) {
                Socket clientSocket = serverSocket.accept();
                System.out.println("\n--- Nuevo cliente conectado: " + clientSocket.getInetAddress().getHostAddress() + " ---");
                new ClientHandler(clientSocket).start();
            }

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    // Función para generar el hash de compromiso (SHA-256)
    private byte[] hashSHA256(String input) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return digest.digest(input.getBytes());
    }

    class ClientHandler extends Thread {
        private Socket clientSocket;
        private DataInputStream in;
        private DataOutputStream out;
        private SecretKey sharedAesKey;

        public ClientHandler(Socket socket) {
            this.clientSocket = socket;
        }

        @Override
        public void run() {
            try {
                out = new DataOutputStream(clientSocket.getOutputStream());
                in = new DataInputStream(clientSocket.getInputStream());

                // 2. Enviar Clave Pública al cliente
                System.out.println("🔑 Enviando clave pública RSA al cliente.");
                ObjectOutputStream keyOut = new ObjectOutputStream(out);
                keyOut.writeObject(keyPair.getPublic());
                keyOut.flush();

                // 3. Recibir Clave AES Cifrada
                int encryptedKeyLength = in.readInt();
                byte[] encryptedAesKey = new byte[encryptedKeyLength];
                in.readFully(encryptedAesKey);
                System.out.println("🔒 Clave AES cifrada recibida. Longitud: " + encryptedKeyLength + " bytes.");

                // 4. Descifrar Clave AES con la Clave Privada RSA
                Cipher rsaCipher = Cipher.getInstance(RSA_ALGORITHM);
                rsaCipher.init(Cipher.DECRYPT_MODE, keyPair.getPrivate());
                byte[] aesKeyBytes = rsaCipher.doFinal(encryptedAesKey);

                sharedAesKey = new SecretKeySpec(aesKeyBytes, AES_ALGORITHM);
                System.out.println("✅ Clave AES descifrada exitosamente. ¡Canal seguro establecido!");

                // 5. Bucle del Juego Cifrado
                secureGameLoop();

            } catch (Exception e) {
                System.err.println("Error en la comunicación con el cliente: " + e.getMessage());
            } finally {
                try {
                    clientSocket.close();
                    System.out.println("--- Cliente desconectado ---");
                } catch (IOException e) {
                    // Ignorar
                }
            }
        }

        private void secureGameLoop() throws Exception {
            Cipher aesDecrypt = Cipher.getInstance("AES/ECB/PKCS5Padding");
            aesDecrypt.init(Cipher.DECRYPT_MODE, sharedAesKey);
            
            Cipher aesEncrypt = Cipher.getInstance("AES/ECB/PKCS5Padding");
            aesEncrypt.init(Cipher.ENCRYPT_MODE, sharedAesKey);
            
            Scanner scanner = new Scanner(System.in);
            
            byte[] clientCommitment = null;
            String serverMove = "";
            
            while (clientSocket.isConnected()) {
                System.out.println("\n-------------------------------------------");
                System.out.println("🤖 Turno del Servidor.");
                
                // --- 1. Servidor elige jugada ---
                while(true) {
                    System.out.print("Elige (piedra, papel, tijera) o 'salir': ");
                    serverMove = scanner.nextLine().toLowerCase();
                    if (serverMove.equals("salir")) {
                        sendEncryptedMessage(aesEncrypt, out, "salir");
                        return;
                    }
                    if (serverMove.matches("piedra|papel|tijera")) {
                        break;
                    }
                    System.out.println("Opción inválida. Intenta de nuevo.");
                }

                // --- 2. Servidor espera el compromiso del cliente ---
                System.out.println("Esperando compromiso cifrado del Cliente...");
                
                // Recibir [Longitud_Hash] [Hash Cifrado]
                int commitmentLength = in.readInt();
                byte[] encryptedCommitment = new byte[commitmentLength];
                in.readFully(encryptedCommitment);
                
                // Descifrar el Hash (compromiso del cliente)
                byte[] decryptedCommitment = aesDecrypt.doFinal(encryptedCommitment);
                clientCommitment = decryptedCommitment;
                System.out.println("✅ Compromiso de Cliente recibido y descifrado.");

                // --- 3. Servidor revela su jugada ---
                System.out.println("Enviando jugada del Servidor...");
                sendEncryptedMessage(aesEncrypt, out, serverMove);
                System.out.println("✅ Servidor reveló su jugada cifrada.");

                // --- 4. Servidor recibe la revelación del cliente (Jugada + Nonce) ---
                System.out.println("Esperando revelación del Cliente (Jugada + Nonce)...");
                
                // Recibir [Longitud_Revelacion] [Revelacion Cifrada]
                int revelationLength = in.readInt();
                byte[] encryptedRevelation = new byte[revelationLength];
                in.readFully(encryptedRevelation);
                
                // Descifrar la revelación
                byte[] decryptedRevelation = aesDecrypt.doFinal(encryptedRevelation);
                String clientRevelation = new String(decryptedRevelation);
                
                String[] parts = clientRevelation.split(":");
                String clientMove = parts[0];
                String clientNonce = parts.length > 1 ? parts[1] : "";
                
                System.out.println("✅ Revelación de Cliente recibida y descifrada: " + clientMove);

                // --- 5. Servidor verifica el compromiso ---
                byte[] calculatedCommitment = ServidorSeguro.this.hashSHA256(clientMove + ":" + clientNonce);
                
                if (Arrays.equals(clientCommitment, calculatedCommitment)) {
                    System.out.println("--- 🛡️ VERIFICACIÓN: El compromiso del cliente es válido. ---");
                    determineWinner(serverMove, clientMove);
                } else {
                    System.out.println("--- 🚨 ADVERTENCIA: ¡El compromiso del cliente NO COINCIDE! ---");
                    System.out.println("El cliente intentó hacer trampa o hubo un error. Servidor gana.");
                }
            }
        }
        
        // Función auxiliar para enviar mensajes cifrados
        private void sendEncryptedMessage(Cipher aesEncrypt, DataOutputStream out, String message) throws Exception {
            byte[] encryptedData = aesEncrypt.doFinal(message.getBytes());
            out.writeInt(encryptedData.length);
            out.write(encryptedData);
            out.flush();
        }

        // Función para determinar el ganador
        private void determineWinner(String move1, String move2) {
            String winner = "";
            if (move1.equals(move2)) {
                winner = "EMPATE";
            } else if ((move1.equals("piedra") && move2.equals("tijera")) ||
                       (move1.equals("papel") && move2.equals("piedra")) ||
                       (move1.equals("tijera") && move2.equals("papel"))) {
                winner = "SERVIDOR GANA";
            } else {
                winner = "CLIENTE GANA";
            }
            System.out.println("\n*** RESULTADO FINAL ***");
            System.out.println("Servidor: " + move1);
            System.out.println("Cliente: " + move2);
            System.out.println("GANADOR: " + winner);
            System.out.println("***********************");
        }
    }
}