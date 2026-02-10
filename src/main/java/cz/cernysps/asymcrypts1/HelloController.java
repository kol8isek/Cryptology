package cz.cernysps.asymcrypts1;

import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;

import java.security.PrivateKey;
import java.security.PublicKey;

public class HelloController {
    private PrivateKey privateKey;
    private PublicKey publicKey;


    @FXML
    private Label lblKlic;

    @FXML
    private TextArea txtOkno1;

    @FXML
    private TextArea txtOknoKlic;

    @FXML
    void onMenuOtevriKlic(ActionEvent event) {
        AsymCrypt ac=new AsymCrypt();
        String nazevSouboru="private_key_cerny.pem";
        privateKey=ac.getPrivateKeyFromPemFile(nazevSouboru);
        txtOknoKlic.setText(ac.getStringFromPemFile(nazevSouboru));
        txtOkno1.setText(ac.desifrujFile("bednarcik.bin", "bednarcikDecrypted.txt", privateKey));
        publicKey = ac.getPublicKeyFromPemFile("public_key_cerny.pem");

    }

}
