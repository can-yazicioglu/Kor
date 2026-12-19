/*
 * Portable C11 scoring for the Kor default model (els-logistic-v1).
 *
 * The library loads models/demo_model.json, applies the contract checks of
 * src/models/core.py and the SHA-256 integrity check, and reproduces the
 * score, contributions and reasons of predict_portable(). It can also load
 * the reliability policy, models/reliability_policy.json, with the checks of
 * src/models/calibrate_reliability.py, and reproduce the calibrated score of
 * apply_calibration() and the action of policy_action(). native/README.md
 * lists the few inputs it refuses although Python accepts them. It performs
 * no I/O, keeps no global state and never invents missing context.
 * Incomplete or out-of-contract features abstain instead of scoring.
 *
 * The model score is an uncalibrated probability from a model trained on
 * synthetic data, and the calibrated score was fitted on synthetic
 * validation data only. Neither is a validated attack probability.
 */
#ifndef KOR_SCORE_H
#define KOR_SCORE_H

#include <stddef.h>

/*
 * Library version. While the major version is 0, a new minor version may
 * change the binary interface, so the shared library's file name carries
 * both numbers, as in libkor_score.so.0.1. KOR_VERSION_NUMBER is the version
 * as one number, 100 for 0.1.0, which kor_version_number() also gives for
 * the library that runs.
 */
#define KOR_VERSION_MAJOR 0
#define KOR_VERSION_MINOR 1
#define KOR_VERSION_PATCH 0
#define KOR_VERSION_NUMBER (KOR_VERSION_MAJOR * 10000 + KOR_VERSION_MINOR * 100 + KOR_VERSION_PATCH)

/*
 * Marks the functions of the public API. The library is compiled with hidden
 * symbol visibility, so a shared build exports these functions and none of
 * its internal helpers. Define KOR_API before including this header to
 * replace the marking.
 */
#ifndef KOR_API
#if defined(__GNUC__) && __GNUC__ >= 4 && !defined(_WIN32) && !defined(__CYGWIN__)
#define KOR_API __attribute__((visibility("default")))
#else
#define KOR_API
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Largest model file accepted, matching the Python runtime loader. */
#define KOR_MAX_MODEL_BYTES ((size_t)512 * 1024)
/* Largest reliability policy file accepted, matching the Python runtime loader. */
#define KOR_MAX_POLICY_BYTES ((size_t)512 * 1024)
/* Number of model features, in the order of enum kor_feature. */
#define KOR_FEATURE_COUNT 11
/* At most three reasons are returned, as in the Python reference. */
#define KOR_MAX_REASONS 3
/* Room for the longest possible reason text, including the terminating NUL. */
#define KOR_REASON_SIZE 384
/* Marks a categorical feature as missing. Mark a numeric feature as missing with NAN. */
#define KOR_MISSING (-1)

typedef enum kor_status {
    KOR_OK = 0,
    KOR_ABSTAIN,               /* no score: incomplete or out-of-contract features, or no finite calibration */
    KOR_ERR_ARGUMENT,          /* a required pointer argument was NULL */
    KOR_ERR_MEMORY,            /* memory allocation failed */
    KOR_ERR_TOO_LARGE,         /* the input exceeds a documented size, nesting or count limit */
    KOR_ERR_JSON,              /* the input is not strict UTF-8 JSON or repeats an object key */
    KOR_ERR_CONTRACT,          /* valid JSON that is not a supported els-logistic-v1 model */
    KOR_ERR_INTEGRITY,         /* the artifact_integrity digest does not match the content */
    KOR_ERR_POLICY_CONTRACT,   /* valid JSON that is not a supported els-reliability-policy-v1 policy */
    KOR_ERR_POLICY_INTEGRITY,  /* the policy's artifact_integrity digest does not match its content */
    KOR_ERR_POLICY_MODEL       /* the policy was made for another model file */
} kor_status;

typedef enum kor_feature {
    KOR_ATTEMPTS_2M = 0,
    KOR_ATTEMPTS_1H,
    KOR_DISTINCT_ACCOUNTS_2M,
    KOR_FAILED_RATIO_24H,
    KOR_HOUR_DEVIATION,
    KOR_TYPICAL_WEEKDAY,
    KOR_GEO_VELOCITY_KMH,
    KOR_NETWORK_FAMILIARITY,
    KOR_ASN_CATEGORY,
    KOR_DEVICE_MANAGED,
    KOR_DEVICE_NEW
} kor_feature;

/* Values of kor_features.network_familiarity. */
enum { KOR_NETWORK_FAMILIAR = 0, KOR_NETWORK_UNFAMILIAR = 1 };

/* Values of kor_features.asn_category. */
enum {
    KOR_ASN_RESIDENTIAL = 0,
    KOR_ASN_BUSINESS = 1,
    KOR_ASN_CLOUD = 2,
    KOR_ASN_VPN = 3,
    KOR_ASN_UNKNOWN = 4
};

/*
 * One sign-in attempt. Start from kor_features_init(), which marks every
 * feature as missing, then set the values you have. The allowed ranges are
 * those of the shared 17-column CSV contract (docs/synthetic_data.md).
 */
typedef struct kor_features {
    double attempts_2m;          /* whole number, 1 to 9007199254740991 */
    double attempts_1h;          /* whole number, attempts_2m to 9007199254740991 */
    double distinct_accounts_2m; /* whole number, 1 to 9007199254740991 */
    double failed_ratio_24h;     /* 0 to 1 */
    double hour_deviation;       /* 0 to 12 */
    double typical_weekday;      /* 0 or 1 */
    double geo_velocity_kmh;     /* 0 to 9007199254740991 */
    int network_familiarity;     /* KOR_NETWORK_* or KOR_MISSING */
    int asn_category;            /* KOR_ASN_* or KOR_MISSING */
    double device_managed;       /* 0 or 1 */
    double device_new;           /* 0 or 1 */
} kor_features;

typedef struct kor_result {
    int risk_score;                                 /* floor(probability * 100 + 0.5), 0 to 100 */
    double probability;                             /* uncalibrated synthetic probability */
    double contributions[KOR_FEATURE_COUNT];        /* additive log-odds, indexed by kor_feature */
    size_t reason_count;                            /* 1 to KOR_MAX_REASONS */
    char reasons[KOR_MAX_REASONS][KOR_REASON_SIZE]; /* NUL-terminated, strongest first */
} kor_result;

/*
 * The action of the reliability policy for a calibrated score, as
 * policy_action() in src/models/calibrate_reliability.py names it. The
 * runtime's sequence rules can raise this action but never lower it. Zero is
 * KOR_ACTION_REVIEW_UNSCORED, so a zeroed result never reads as monitor.
 */
typedef enum kor_action {
    KOR_ACTION_REVIEW_UNSCORED = 0, /* no calibrated score: review, never a silent low-risk default */
    KOR_ACTION_MONITOR,
    KOR_ACTION_MFA,
    KOR_ACTION_REVIEW
} kor_action;

typedef struct kor_calibrated {
    double probability; /* calibrated on synthetic validation data only */
    int risk_score;     /* floor(100 * probability + 0.5), 0 to 100 */
    kor_action action;  /* the policy's action for risk_score */
} kor_calibrated;

typedef struct kor_model kor_model;
typedef struct kor_policy kor_policy;

/*
 * Parses and validates a model file held in memory. The buffer does not need
 * a terminating NUL. On success *model owns a new model that the caller
 * releases with kor_model_free(). On failure *model is NULL.
 */
KOR_API kor_status kor_model_load(const char *json, size_t length, kor_model **model);

/* Releases a model. Passing NULL is allowed. */
KOR_API void kor_model_free(kor_model *model);

/* The model_version string of a loaded model, owned by the model. */
KOR_API const char *kor_model_version(const kor_model *model);

/* Marks every feature as missing. */
KOR_API void kor_features_init(kor_features *features);

/*
 * Reads one JSON object with exactly the 11 feature names as keys. Values
 * that are null, of the wrong JSON type or an unknown category become
 * missing, and an object with other keys leaves every feature missing, so
 * kor_score() abstains as the Python reference does. Returns KOR_ERR_JSON
 * or KOR_ERR_TOO_LARGE when the text itself is not acceptable JSON.
 */
KOR_API kor_status kor_features_parse(const char *json, size_t length, kor_features *features);

/*
 * Scores one attempt. Returns KOR_OK with *result filled in, or KOR_ABSTAIN
 * with *result zeroed when any feature is missing or outside its range.
 * The model is never modified, so one model can serve several threads.
 */
KOR_API kor_status kor_score(const kor_model *model, const kor_features *features, kor_result *result);

/*
 * Parses and validates a reliability policy file held in memory
 * (els-reliability-policy-v1) with the checks of validate_policy() and the
 * runtime's binding to the model: the policy must name the model_version and
 * training_data_sha256 of `model` and the SHA-256 of the exact bytes that
 * kor_model_load() read it from. The buffer does not need a terminating NUL.
 * On success *policy owns a new policy that the caller releases with
 * kor_policy_free(). It keeps no reference to the model, which may be freed
 * first. On failure *policy is NULL.
 */
KOR_API kor_status kor_policy_load(const char *json, size_t length, const kor_model *model, kor_policy **policy);

/* Releases a policy. Passing NULL is allowed. */
KOR_API void kor_policy_free(kor_policy *policy);

/* The policy_version string of a loaded policy, owned by the policy. */
KOR_API const char *kor_policy_version(const kor_policy *policy);

/*
 * Calibrates an uncalibrated probability from kor_score() as
 * apply_calibration() does, and sets the policy's action for the calibrated
 * score. Pass only the probability of a result that kor_score() returned
 * with KOR_OK: an abstained result holds a zero probability, which would
 * calibrate like a real one. Returns KOR_ABSTAIN, with a zero score and
 * probability and the action KOR_ACTION_REVIEW_UNSCORED, when the
 * probability is not between 0 and 1 or the calibrated log-odds are not
 * finite. The policy is never modified, so one policy can serve several
 * threads.
 */
KOR_API kor_status kor_calibrate(const kor_policy *policy, double probability, kor_calibrated *calibrated);

/*
 * The policy's action for a calibrated risk score from 0 to 100. Any other
 * score, or a NULL policy, gives KOR_ACTION_REVIEW_UNSCORED.
 */
KOR_API kor_action kor_policy_action(const kor_policy *policy, int risk_score);

/* "review_unscored", "monitor", "mfa" or "review", or NULL for another value. */
KOR_API const char *kor_action_name(kor_action action);

/* The CSV and JSON name of a feature, such as "attempts_2m", or NULL. */
KOR_API const char *kor_feature_name(kor_feature feature);

/* A short English description of a status code. */
KOR_API const char *kor_status_string(kor_status status);

/*
 * The version of the library that runs, as text such as "0.1.0", which the
 * caller does not free. It is the version of the header the library was
 * built with, and can differ from the version of the header a program was
 * compiled with when the program loads the shared library at run time.
 */
KOR_API const char *kor_version(void);

/*
 * The same version as one number, as KOR_VERSION_NUMBER gives it for the
 * header. The major and minor versions, which fix the binary interface, are
 * those of the header when kor_version_number() / 100 equals
 * KOR_VERSION_NUMBER / 100.
 */
KOR_API int kor_version_number(void);

#ifdef __cplusplus
}
#endif

#endif
