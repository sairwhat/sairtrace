package org.sairtrace.detectionlab;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/** A declared but inert service fixture; it does not start work or persist. */
public final class PassiveService extends Service {
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
