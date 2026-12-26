#ifndef MITMCAT_GO_H
#define MITMCAT_GO_H

#ifdef __cplusplus
extern "C" {
#endif

void mitmcat_set_control_token(const char *token);
int mitmcat_set_dirs(const char *data_dir, const char *spool_dir);
int mitmcat_start(int port, const char *log_path);
void mitmcat_stop(void);
char *mitmcat_captures_json(void);
char *mitmcat_captures_since_json(long long after_id);
void mitmcat_clear_captures(void);
char *mitmcat_body_chunk(long long id, const char *part, long long offset, long long *out_len);
char *mitmcat_ca_pem(void);
char *mitmcat_log_tail(void);
void mitmcat_clear_log(void);
void mitmcat_free_string(char *s);

#ifdef __cplusplus
}
#endif

#endif
