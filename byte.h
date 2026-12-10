#ifndef BYTE_H____
#define BYTE_H____

extern void byte_zero(void *, long long);
extern void byte_copy(void *, long long, const void *);
extern void byte_copyr(void *, long long, const void *);
extern int byte_isequal(const void *, long long, const void *);

#endif
