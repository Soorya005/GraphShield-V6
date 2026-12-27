#include <stdio.h>
static void ins_sort(int *a, int n) {
    for (int i = 1; i < n; ++i) {
        int k = a[i], j = i - 1;
        while (j >= 0 && a[j] > k) { a[j + 1] = a[j]; j--; }
        a[j + 1] = k;
    }
}
static int bsearch_idx(const int *a, int n, int target) {
    int lo = 0, hi = n - 1;
    while (lo <= hi) {
        int mid = lo + (hi - lo) / 2;
        if (a[mid] == target) return mid;
        if (a[mid] < target) lo = mid + 1; else hi = mid - 1;
    }
    return -1;
}
int main(void) {
    int vals[] = {42, 7, 19, 3, 88, 15, 29, 1};
    ins_sort(vals, 8);
    printf("idx=%d\n", bsearch_idx(vals, 8, 19));
    return 0;
}
