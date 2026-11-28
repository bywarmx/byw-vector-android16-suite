package byw.bypass.injector;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView tv = new TextView(this);
        tv.setText("[bywZero] Injector Root Bypass Activo.\nOculta Root y herramientas de desarrollo para HTTP Injector.");
        tv.setTextSize(18f);
        tv.setPadding(40, 40, 40, 40);
        setContentView(tv);
    }
}
