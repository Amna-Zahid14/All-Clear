// §9 Topic Traceability: class templates, dynamic memory, deep vs. shallow copy,
//   operator overloading, destructors (01-Oct, 27-Nov)
#ifndef DYNAMICARRAY_H
#define DYNAMICARRAY_H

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
    ~DynamicArray();

    void add(T item);
    void removeAt(int index);
    T get(int index) const;
    T& operator[](int index);
    const T& operator[](int index) const;
    int size() const;
};

#endif // DYNAMICARRAY_H
