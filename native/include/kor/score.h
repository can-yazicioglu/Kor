/*
 * Portable C11 scoring for the Kor default model (els-logistic-v1).
 *
 * The library loads models/demo_model.json, applies the contract checks of
 * src/models/core.py and the SHA-256 integrity check, and reproduces the
 * score, contributions and reasons of predict_portable(). native/README.md
 * lists the few inputs it refuses although Python accepts them. It performs
 * no I/O, keeps no global state and never invents missing context.
 * Incomplete or out-of-contract features abstain instead of scoring.
 *
 * The score is an uncalibrated probability from a model trained on synthetic
 * data. It is not a validated attack probability.
 */
#ifndef KOR_SCORE_H
#define KOR_SCORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Largest model file accepted, matching the Python runtime loader. */
#define KOR_MAX_MODEL_BYTES ((size_t)512 * 1024)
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
    KOR_ABSTAIN,        /* features are incomplete or outside the contract: no score */
    KOR_ERR_ARGUMENT,   /* a required pointer argument was NULL */
    KOR_ERR_MEMORY,     /* memory allocation failed */
    KOR_ERR_TOO_LARGE,  /* the input exceeds a documented size, nesting or count limit */
    KOR_ERR_JSON,       /* the input is not strict UTF-8 JSON or repeats an object key */
    KOR_ERR_CONTRACT,   /* valid JSON that is not a supported els-logistic-v1 model */
    KOR_ERR_INTEGRITY   /* the artifact_integrity digest does not match the content */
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

typedef struct kor_model kor_model;

/*
 * Parses and validates a model file held in memory. The buffer does not need
 * a terminating NUL. On success *model owns a new model that the caller
 * releases with kor_model_free(). On failure *model is NULL.
 */
kor_status kor_model_load(const char *json, size_t length, kor_model **model);

/* Releases a model. Passing NULL is allowed. */
void kor_model_free(kor_model *model);

/* The model_version string of a loaded model, owned by the model. */
const char *kor_model_version(const kor_model *model);

/* Marks every feature as missing. */
void kor_features_init(kor_features *features);

/*
 * Reads one JSON object with exactly the 11 feature names as keys. Values
 * that are null, of the wrong JSON type or an unknown category become
 * missing, and an object with other keys leaves every feature missing, so
 * kor_score() abstains as the Python reference does. Returns KOR_ERR_JSON
 * or KOR_ERR_TOO_LARGE when the text itself is not acceptable JSON.
 */
kor_status kor_features_parse(const char *json, size_t length, kor_features *features);

/*
 * Scores one attempt. Returns KOR_OK with *result filled in, or KOR_ABSTAIN
 * with *result zeroed when any feature is missing or outside its range.
 * The model is never modified, so one model can serve several threads.
 */
kor_status kor_score(const kor_model *model, const kor_features *features, kor_result *result);

/* The CSV and JSON name of a feature, such as "attempts_2m", or NULL. */
const char *kor_feature_name(kor_feature feature);

/* A short English description of a status code. */
const char *kor_status_string(kor_status status);

#ifdef __cplusplus
}
#endif

#endif
