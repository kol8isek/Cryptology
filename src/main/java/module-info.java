module cz.cernysps.asymcrypts1 {
    requires javafx.controls;
    requires javafx.fxml;


    opens cz.cernysps.asymcrypts1 to javafx.fxml;
    exports cz.cernysps.asymcrypts1;
}