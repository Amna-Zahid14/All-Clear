// §9 Topic Traceability: class templates, dynamic memory, deep vs. shallow copy,
//   operator overloading, destructors (01-Oct, 27-Nov)
#ifndef DYNAMICARRAY_H
#define DYNAMICARRAY_H

#include <stdexcept>

template <typename T>
class DynamicArray {
private:
    T* data;
    int count;
    int capacity;

    // Grows the internal buffer — called internally when count == capacity
    void resize();

public:
    DynamicArray();
    DynamicArray(const DynamicArray<T>& other); // deep copy
    DynamicArray<T>& operator=(const DynamicArray<T>& other);
    ~DynamicArray();

    void add(T item);
    void removeAt(int index);
    T get(int index) const;
    T& operator[](int index);
    const T& operator[](int index) const;
    int size() const;
};

template <typename T>
DynamicArray<T>::DynamicArray() : data(nullptr), count(0), capacity(4) {
    data = new T[capacity];
}

template <typename T>
DynamicArray<T>::DynamicArray(const DynamicArray<T>& other)
    : data(nullptr), count(other.count), capacity(other.capacity) {
    // Allocate a separate buffer so mutating a copy never mutates the original
    // and destroying both does not double-free the same pointer.
    data = new T[capacity];
    for (int i = 0; i < count; ++i) {
        data[i] = other.data[i];
    }
}

template <typename T>
DynamicArray<T>& DynamicArray<T>::operator=(const DynamicArray<T>& other) {
    // Guard against self-assignment before freeing existing buffer.
    if (this == &other) {
        return *this;
    }

    T* newData = new T[other.capacity];
    for (int i = 0; i < other.count; ++i) {
        newData[i] = other.data[i];
    }

    delete[] data;
    data = newData;
    count = other.count;
    capacity = other.capacity;
    return *this;
}

template <typename T>
DynamicArray<T>::~DynamicArray() {
    // Explicit delete[] required because this class manages raw heap memory.
    delete[] data;
    data = nullptr;
}

template <typename T>
void DynamicArray<T>::resize() {
    int newCapacity = capacity * 2;
    T* newData = new T[newCapacity];

    for (int i = 0; i < count; ++i) {
        newData[i] = data[i];
    }

    delete[] data;
    data = newData;
    capacity = newCapacity;
}

template <typename T>
void DynamicArray<T>::add(T item) {
    if (count == capacity) {
        resize();
    }
    data[count] = item;
    ++count;
}

template <typename T>
void DynamicArray<T>::removeAt(int index) {
    if (index < 0 || index >= count) {
        throw std::out_of_range("DynamicArray::removeAt index out of range");
    }

    for (int i = index; i < count - 1; ++i) {
        data[i] = data[i + 1];
    }
    --count;
}

template <typename T>
T DynamicArray<T>::get(int index) const {
    if (index < 0 || index >= count) {
        throw std::out_of_range("DynamicArray::get index out of range");
    }
    return data[index];
}

template <typename T>
T& DynamicArray<T>::operator[](int index) {
    if (index < 0 || index >= count) {
        throw std::out_of_range("DynamicArray::operator[] index out of range");
    }
    return data[index];
}

template <typename T>
const T& DynamicArray<T>::operator[](int index) const {
    if (index < 0 || index >= count) {
        throw std::out_of_range("DynamicArray::operator[] const index out of range");
    }
    return data[index];
}

template <typename T>
int DynamicArray<T>::size() const {
    return count;
}

#endif // DYNAMICARRAY_H
