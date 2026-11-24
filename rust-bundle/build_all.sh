#!/bin/bash
# build_all.sh
# Cross-platform build script for react-native-nitro-crypto rust-bundle

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "🚀 Building React Native Rust Crypto Library..."

# 解析命令行参数
AUTO_CONFIRM=false
while getopts "y" opt; do
  case $opt in
    y)
      AUTO_CONFIRM=true
      echo "🤖 Auto-confirm enabled (-y)"
      ;;
    \?)
      echo "Invalid option: -$OPTARG" >&2
      exit 1
      ;;
  esac
done

# 清理
echo "🧹 Cleaning previous builds..."
cargo clean

# 1. 生成绑定并构建库
echo "🔧 Building Rust library..."
cargo build --release

if [ $? -ne 0 ]; then
    echo "❌ Failed to build Rust library"
    exit 1
fi

echo "✅ Rust library built successfully"

# 2. 构建 iOS 库（可选）
if [ "$AUTO_CONFIRM" = true ]; then
    REPLY="y"
else
    read -p "Do you want to build iOS libraries? (y/n): " -n 1 -r
    echo
fi
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "📱 Building iOS libraries..."
    mkdir -p target/xcframework
    
    # 构建各个架构
    IOS_TARGETS=("x86_64-apple-ios" "aarch64-apple-ios-sim" "aarch64-apple-ios" "x86_64-apple-ios-macabi" "aarch64-apple-ios-macabi")
    
    for target in "${IOS_TARGETS[@]}"; do
        echo "  Building for $target..."
        cargo build --target "$target" --release
        
        if [ $? -ne 0 ]; then
            echo "❌ Failed to build for $target"
            exit 1
        fi
    done
    
    # ===== 动态库构建 (Dynamic Framework) =====
    # 使用 dylib 代替 .a 以解决多个 Rust 模块符号冲突问题
    
    # 创建模拟器通用动态库
    echo "  Creating universal simulator dynamic library..."
    mkdir -p target/universal/ios-sim
    xcrun lipo -create \
        target/x86_64-apple-ios/release/librn_node_crypto.dylib \
        target/aarch64-apple-ios-sim/release/librn_node_crypto.dylib \
        -output target/universal/ios-sim/librn_node_crypto.dylib
    
    # 创建设备动态库目录
    echo "  Preparing device dynamic library..."
    mkdir -p target/universal/ios-device
    cp target/aarch64-apple-ios/release/librn_node_crypto.dylib \
       target/universal/ios-device/librn_node_crypto.dylib
       
    # 创建 Mac Catalyst 动态库
    echo "  Creating Mac Catalyst dynamic library..."
    mkdir -p target/universal/ios-macabi
    xcrun lipo -create \
        target/x86_64-apple-ios-macabi/release/librn_node_crypto.dylib \
        target/aarch64-apple-ios-macabi/release/librn_node_crypto.dylib \
        -output target/universal/ios-macabi/librn_node_crypto.dylib
    
    # 设置正确的 install_name (使用 @rpath)
    echo "  Setting install names..."
    install_name_tool -id @rpath/RNCrypto.framework/RNCrypto \
        target/universal/ios-sim/librn_node_crypto.dylib
    install_name_tool -id @rpath/RNCrypto.framework/RNCrypto \
        target/universal/ios-device/librn_node_crypto.dylib
    install_name_tool -id @rpath/RNCrypto.framework/Versions/A/RNCrypto \
        target/universal/ios-macabi/librn_node_crypto.dylib
    
    # 创建 Framework 结构
    echo "  Creating Framework structure..."
    FRAMEWORK_SIM="target/universal/ios-sim/RNCrypto.framework"
    FRAMEWORK_DEVICE="target/universal/ios-device/RNCrypto.framework"
    FRAMEWORK_MACABI="target/universal/ios-macabi/RNCrypto.framework"
    
    # 清理旧的 Framework
    rm -rf "$FRAMEWORK_SIM" "$FRAMEWORK_DEVICE" "$FRAMEWORK_MACABI"
    
    # 创建模拟器 Framework (iOS shallow bundle)
    mkdir -p "$FRAMEWORK_SIM/Headers"
    cp target/universal/ios-sim/librn_node_crypto.dylib "$FRAMEWORK_SIM/RNCrypto"
    cp include/*.h "$FRAMEWORK_SIM/Headers/"
    
    # 创建设备 Framework (iOS shallow bundle)
    mkdir -p "$FRAMEWORK_DEVICE/Headers"
    cp target/universal/ios-device/librn_node_crypto.dylib "$FRAMEWORK_DEVICE/RNCrypto"
    cp include/*.h "$FRAMEWORK_DEVICE/Headers/"
    
    # 创建 Mac Catalyst Framework (macOS deep bundle)
    mkdir -p "$FRAMEWORK_MACABI/Versions/A/Headers"
    mkdir -p "$FRAMEWORK_MACABI/Versions/A/Resources"
    cp target/universal/ios-macabi/librn_node_crypto.dylib "$FRAMEWORK_MACABI/Versions/A/RNCrypto"
    cp include/*.h "$FRAMEWORK_MACABI/Versions/A/Headers/"
    
    # 创建符号链接 (必须使用相对路径并在目标目录下执行,否则 xcodebuild 会忽略损坏的链接)
    pushd "$FRAMEWORK_MACABI/Versions" > /dev/null
    ln -s "A" "Current"
    popd > /dev/null
    
    pushd "$FRAMEWORK_MACABI" > /dev/null
    ln -s "Versions/Current/Headers" "Headers"
    ln -s "Versions/Current/Resources" "Resources"
    ln -s "Versions/Current/RNCrypto" "RNCrypto"
    popd > /dev/null
    
    # 创建 Info.plist for Frameworks
    cat > "$FRAMEWORK_SIM/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>RNCrypto</string>
    <key>CFBundleIdentifier</key>
    <string>com.iwater.RNCrypto</string>
    <key>CFBundleName</key>
    <string>RNCrypto</string>
    <key>CFBundlePackageType</key>
    <string>FMWK</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>MinimumOSVersion</key>
    <string>13.0</string>
</dict>
</plist>
PLIST
    cp "$FRAMEWORK_SIM/Info.plist" "$FRAMEWORK_DEVICE/Info.plist"
    # maccatalyst requires Info.plist in the root for XCFramework creation, AND in Resources/ for deep bundle
    cp "$FRAMEWORK_SIM/Info.plist" "$FRAMEWORK_MACABI/Versions/A/Resources/Info.plist"
    # 生成 XCFramework
    echo "  Creating XCFramework..."
    rm -rf target/xcframework/RNCrypto.xcframework
    
    xcodebuild -create-xcframework \
        -framework "$FRAMEWORK_SIM" \
        -framework "$FRAMEWORK_DEVICE" \
        -framework "$FRAMEWORK_MACABI" \
        -output target/xcframework/RNCrypto.xcframework
    
    if [ $? -eq 0 ]; then
        echo "✅ iOS XCFramework built successfully!"
        echo "  XCFramework: target/xcframework/RNCrypto.xcframework"
    else
        echo "❌ Failed to create XCFramework"
        exit 1
    fi
fi

# 3. 构建 Android 库（可选）
if [ "$AUTO_CONFIRM" = true ]; then
    REPLY="y"
else
    read -p "Do you want to build Android libraries? (y/n): " -n 1 -r
    echo
fi
if [[ $REPLY =~ ^[Yy]$ ]]; then
    echo "🤖 Building Android libraries..."
    
    # 检查并设置 NDK
    if [ -z "$ANDROID_NDK_HOME" ]; then
        ANDROID_NDK_HOME="$HOME/Library/Android/sdk/ndk/27.1.12297006"
        if [ ! -d "$ANDROID_NDK_HOME" ]; then
            echo "❌ Android NDK not found at $ANDROID_NDK_HOME"
            echo "Please set ANDROID_NDK_HOME environment variable"
            exit 1
        fi
    fi
    
    echo "  Using NDK at: $ANDROID_NDK_HOME"
    
    # Android 目标架构
    ANDROID_TARGETS=(
        "aarch64-linux-android"
        "armv7-linux-androideabi" 
        "i686-linux-android"
        "x86_64-linux-android"
    )
    
    for target in "${ANDROID_TARGETS[@]}"; do
        echo "  Building for $target..."
        RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384" cargo ndk --target "$target" --platform 21 build --release
        
        if [ $? -ne 0 ]; then
            echo "❌ Failed to build for $target"
            exit 1
        fi
    done
    
    # 整理输出
    mkdir -p target/universal/android/{arm64-v8a,armeabi-v7a,x86,x86_64}
    
    cp target/aarch64-linux-android/release/librn_node_crypto.so \
       target/universal/android/arm64-v8a/
    cp target/armv7-linux-androideabi/release/librn_node_crypto.so \
       target/universal/android/armeabi-v7a/
    cp target/i686-linux-android/release/librn_node_crypto.so \
       target/universal/android/x86/
    cp target/x86_64-linux-android/release/librn_node_crypto.so \
       target/universal/android/x86_64/
    
    echo "✅ Android libraries built successfully!"
    echo "  ARM64: target/universal/android/arm64-v8a/librn_node_crypto.so"
    echo "  ARMv7: target/universal/android/armeabi-v7a/librn_node_crypto.so"
    echo "  x86: target/universal/android/x86/librn_node_crypto.so"
    echo "  x86_64: target/universal/android/x86_64/librn_node_crypto.so"
fi

# 4. 运行 Rust 测试
echo "🧪 Running Rust tests..."
if cargo test -- --test-threads=1 --nocapture; then
    echo "✅ All tests passed!"
else
    echo "⚠️ Some tests failed, but build succeeded"
fi

echo ""
echo "🎉 Build completed successfully!"
echo ""
echo "📁 Output summary:"
echo "  - Rust library: target/release/librn_node_crypto.dylib (or .so on Linux)"
echo "  - Header file: include/"
if [ -d "target/xcframework/RNCrypto.xcframework" ]; then
    echo "  - iOS XCFramework: target/xcframework/RNCrypto.xcframework"
fi
if [ -d "target/universal/android" ]; then
    echo "  - Android libraries: target/universal/android/"
fi
