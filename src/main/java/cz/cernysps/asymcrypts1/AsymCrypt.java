package cz.cernysps.asymcrypts1;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class AsymCrypt {
    private PrivateKey _getPrivateKeyFromPemFile(String fileWithPrivateKeyPem) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        // 1. Načtu privátní klíč z PEM souboru do bajtového pole
        byte[] privateKeyBytes = Files.readAllBytes(Path.of(fileWithPrivateKeyPem));
        // 2. Pole bajtů převedu na řetězec
        String privKeyPEM = new String(privateKeyBytes);
        // 3. Z řetezce odstraním hlavičku, patičku a bíle znaky
        privKeyPEM = privKeyPEM
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");

        // 4. pomocí Base64 dekóduju čitelný text do binární formy klíče
        byte [] privateKeyDER = Base64.getDecoder().decode(privKeyPEM);
        // 5. binární formu tajného klíče PKCS#8 převedu do formátu vhodného pro Javu
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(privateKeyDER);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        PrivateKey privateKey = kf.generatePrivate(spec);
        // Metoda vrátí odkaz na privátní klíč
        return privateKey;
    }
    public PrivateKey getPrivateKeyFromPemFile(String fileWithPrivateKeyPem) {
        try {
            return _getPrivateKeyFromPemFile(fileWithPrivateKeyPem);
        } catch (IOException e) {
            throw new RuntimeException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        } catch (InvalidKeySpecException e) {
            throw new RuntimeException(e);
        }
    }
    public String getStringFromPemFile(String nameFileOfPem){
        try {
            return Files.readString(Path.of(nameFileOfPem));
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
    private String _desifrujFile(String vstupniSoubor, String vystupniSoubor, PrivateKey pk) throws IOException, InvalidKeyException, NoSuchPaddingException, NoSuchAlgorithmException, IllegalBlockSizeException, BadPaddingException {
    byte[] zasifrovanaData = Files.readAllBytes(Path.of(vstupniSoubor));
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.DECRYPT_MODE, pk);
        byte[] desifrovanaData = cipher.doFinal(zasifrovanaData);
        Files.write(Path.of(vystupniSoubor), desifrovanaData);
        return new String(desifrovanaData);
    }
    public String desifrujFile(String vstupniSoubor, String vystupniSoubor, PrivateKey pk){
        try {
            return  _desifrujFile(vstupniSoubor, vystupniSoubor, pk);

        } catch (IOException e) {
            System.out.println("Došlo k výjimce IO ");
            throw new RuntimeException(e);
        } catch (InvalidKeyException e) {
            throw new RuntimeException(e);
        } catch (NoSuchPaddingException e) {
            throw new RuntimeException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        } catch (IllegalBlockSizeException e) {
            throw new RuntimeException(e);
        } catch (BadPaddingException e) {
            throw new RuntimeException(e);
        }
    }
    private PublicKey _getPublicKeyFromPemFile(String fileWithPublicKeyPem) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        // 1. Načtu privátní klíč z PEM souboru do bajtového pole
        byte[] publicKeyBytes = Files.readAllBytes(Path.of(fileWithPublicKeyPem));
        // 2. Pole bajtů převedu na řetězec
        String pubKeyPEM = new String(publicKeyBytes);
        // 3. Z řetezce odstraním hlavičku, patičku a bíle znaky
        pubKeyPEM = pubKeyPEM
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");

        // 4. pomocí Base64 dekóduju čitelný text do binární formy klíče
        byte [] publicKeyDER = Base64.getDecoder().decode(pubKeyPEM);
        // 5. binární formu tajného klíče PKCS#8 převedu do formátu vhodného pro Javu
        X509EncodedKeySpec spec = new X509EncodedKeySpec(publicKeyDER);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        PublicKey publicKey = kf.generatePublic(spec);

        // Metoda vrátí odkaz na privátní klíč
        return publicKey;
    }
    public PublicKey getPublicKeyFromPemFile(String fileWithPublicKeyPem) {
        try {
            return _getPublicKeyFromPemFile(fileWithPublicKeyPem);
        } catch (IOException e) {
            throw new RuntimeException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        } catch (InvalidKeySpecException e) {
            throw new RuntimeException(e);
        }
    }
}
