plugins {
    id("com.android.application")
}

android {
    namespace = "org.sairtrace.detectionlab"
    compileSdk = 36

    defaultConfig {
        applicationId = "org.sairtrace.detectionlab"
        minSdk = 23
        targetSdk = 33
        versionCode = 1
        versionName = "1.0"
    }

    flavorDimensions += "scenario"
    productFlavors {
        create("normal") { dimension = "scenario" }
        create("blankLabel") {
            dimension = "scenario"
            applicationIdSuffix = ".blank"
        }
        create("whitespaceLabel") {
            dimension = "scenario"
            applicationIdSuffix = ".whitespace"
        }
        create("transparentIcon") {
            dimension = "scenario"
            applicationIdSuffix = ".transparent"
        }
        create("missingIcon") {
            dimension = "scenario"
            applicationIdSuffix = ".missingicon"
        }
        create("noLauncher") {
            dimension = "scenario"
            applicationIdSuffix = ".background"
        }
        create("sensitivePermission") {
            dimension = "scenario"
            applicationIdSuffix = ".permission"
        }
        create("backgroundService") {
            dimension = "scenario"
            applicationIdSuffix = ".service"
        }
        create("combinedConcern") {
            dimension = "scenario"
            applicationIdSuffix = ".combined"
        }
    }
}
