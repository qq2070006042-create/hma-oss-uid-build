#pragma once
#define ANDROID_LOG_DEBUG 3
#define ANDROID_LOG_ERROR 6
#define ANDROID_LOG_FATAL 7
#define ANDROID_LOG_INFO 4
#define ANDROID_LOG_WARN 5
extern "C" int __android_log_print(int, const char*, const char*, ...);
