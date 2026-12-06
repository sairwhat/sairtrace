package org.sairtrace.detectionlab;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public final class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        TextView label = new TextView(this);
        label.setText("Harmless SairTrace detection fixture. No data is collected or sent.");
        label.setPadding(32, 32, 32, 32);
        setContentView(label);
    }
}
