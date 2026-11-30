// §9 Topic Traceability: templates with multiple type parameters (27-Nov)
#ifndef PAIR_H
#define PAIR_H

template <typename K, typename V>
class Pair {
public:
    K key;
    V value;

    Pair();
    Pair(K key, V value);
};

#endif // PAIR_H
