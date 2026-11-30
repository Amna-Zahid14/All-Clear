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

template <typename K, typename V>
Pair<K, V>::Pair() : key(), value() {
}

template <typename K, typename V>
Pair<K, V>::Pair(K key, V value) : key(key), value(value) {
}

#endif // PAIR_H
