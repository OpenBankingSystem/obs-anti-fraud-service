package ua.obs.antifraud.application;

import java.util.Collection;

/** Serializes assessments that share a subject, across replicas, until the surrounding transaction ends. */
public interface SubjectLocks {
    /** Acquires all locks in an implementation-defined global order, so overlapping requests cannot deadlock. */
    void acquire(Collection<String> subjects);
}
